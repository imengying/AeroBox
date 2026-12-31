use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEADLINE: Duration = Duration::from_secs(10);
const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;

pub fn executable(name: &str) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    for directory in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let path = Path::new(directory).join(name);
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if metadata.is_file()
            && metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
            && metadata.mode() & 0o111 != 0
        {
            return Ok(path.to_string_lossy().into_owned());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("managed TUN requires a trusted system {name} executable"),
    ))
}

// Mutating callers await completion without selecting against cancellation.
pub async fn run(
    lease: BorrowedFd<'_>,
    executable: &str,
    args: &[&str],
    input: &[u8],
) -> io::Result<Vec<u8>> {
    if crate::platform::privileges::delegated()
        && Path::new(executable)
            .file_name()
            .is_some_and(|name| name == "nft")
    {
        return crate::platform::privileges::nft(lease, args, input).await;
    }
    let mut command = tokio::process::Command::new(executable);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let lease = lease.as_raw_fd();
    // Surviving helpers retain the flock after SIGKILL, serializing recovery with their commit.
    unsafe {
        command.pre_exec(move || {
            // Preserve only the network capabilities granted to AeroBox when
            // executing the trusted system nft utility as the desktop user.
            #[repr(C)]
            struct Header {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct Caps {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let mut header = Header {
                version: 0x20080522,
                pid: 0,
            };
            let mut caps = [Caps {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            if libc::syscall(libc::SYS_capget, &mut header, caps.as_mut_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            let network = (1u32 << 12) | (1u32 << 13);
            caps[0].inheritable = caps[0].permitted & network;
            caps[1].inheritable = 0;
            if libc::syscall(libc::SYS_capset, &header, caps.as_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            for cap in [12, 13] {
                if caps[0].inheritable & (1 << cap) != 0
                    && libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, cap, 0, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            let flags = libc::fcntl(lease, libc::F_GETFD);
            if flags < 0 || libc::fcntl(lease, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap().take(OUTPUT_LIMIT + 1);
    let mut stderr = child.stderr.take().unwrap().take(OUTPUT_LIMIT + 1);
    let mut output = Vec::new();
    let mut error = Vec::new();
    let result = tokio::time::timeout(DEADLINE, async {
        tokio::try_join!(
            async {
                stdin.write_all(input).await?;
                drop(stdin);
                Ok::<_, io::Error>(())
            },
            stdout.read_to_end(&mut output),
            stderr.read_to_end(&mut error),
        )?;
        child.wait().await
    })
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{executable} timed out; completion requires reconciliation"),
        ))
    });
    let status = match result {
        Ok(status) => status,
        Err(error) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(error);
        }
    };
    if output.len() as u64 > OUTPUT_LIMIT || error.len() as u64 > OUTPUT_LIMIT {
        return Err(io::Error::other(format!(
            "{executable} output exceeded limit"
        )));
    }
    if !status.success() {
        return Err(io::Error::other(format!(
            "{executable} failed ({status}): {}",
            String::from_utf8_lossy(&error).trim()
        )));
    }
    Ok(output)
}

pub(super) async fn nft(
    lease: BorrowedFd<'_>,
    executable: &str,
    batch: serde_json::Value,
) -> io::Result<()> {
    let input = encode_nft(batch)?;
    run(lease, executable, &["-j", "-f", "-"], &input).await?;
    Ok(())
}

pub(super) fn encode_nft(batch: serde_json::Value) -> io::Result<Vec<u8>> {
    serde_json::to_vec(&batch).map_err(io::Error::other)
}

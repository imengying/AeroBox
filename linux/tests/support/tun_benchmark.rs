//! Opt-in measurements inside desktop_privileges' private namespaces.
use std::{
    io::{self, BufRead, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

const MIB: usize = 1024 * 1024;
const MAX_BYTES: usize = 64 * MIB;
const DEFAULT_BYTES: usize = 16 * MIB;
const PORT: u16 = 19124;
const READY: u8 = 0xa5;

#[derive(Clone, Copy)]
pub struct Options {
    pub bytes: usize,
}

impl Options {
    pub fn from_args() -> Option<Self> {
        let enabled = std::env::args().any(|arg| arg == "--bench-tun");
        let bytes = std::env::args().find_map(|arg| {
            arg.strip_prefix("--bytes=")
                .map(|value| value.parse::<usize>().expect("--bytes must be an integer"))
        });
        assert!(enabled || bytes.is_none(), "--bytes requires --bench-tun");
        enabled.then(|| {
            let bytes = bytes.unwrap_or(DEFAULT_BYTES);
            assert!(
                (1..=MAX_BYTES).contains(&bytes),
                "--bytes must be in 1..=67108864"
            );
            Self { bytes }
        })
    }
}

/// A fixture child is always killed/reaped if its owner exits early.
pub struct OwnedChild(pub Child);

impl OwnedChild {
    pub fn spawn(command: &mut Command) -> Self {
        Self(command.spawn().unwrap())
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn pattern() -> [u8; 64 * 1024] {
    std::array::from_fn(|offset| (offset as u8).wrapping_mul(31).wrapping_add(17))
}

fn send_payload(stream: &mut TcpStream, bytes: usize) -> io::Result<blake3::Hash> {
    let block = pattern();
    let mut remaining = bytes;
    let mut hash = blake3::Hasher::new();
    while remaining != 0 {
        let size = remaining.min(block.len());
        stream.write_all(&block[..size])?;
        hash.update(&block[..size]);
        remaining -= size;
    }
    Ok(hash.finalize())
}

fn receive_payload(stream: &mut TcpStream, bytes: usize) -> io::Result<blake3::Hash> {
    let mut block = [0; 64 * 1024];
    let mut remaining = bytes;
    let mut hash = blake3::Hasher::new();
    while remaining != 0 {
        let size = remaining.min(block.len());
        stream.read_exact(&mut block[..size])?;
        hash.update(&block[..size]);
        remaining -= size;
    }
    Ok(hash.finalize())
}

fn eof(stream: &mut TcpStream) -> io::Result<()> {
    if stream.read(&mut [0])? != 0 {
        return Err(io::Error::other("unexpected bytes after benchmark payload"));
    }
    Ok(())
}

fn peer_connection(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    let (_, port) = super::support::socks_handshake(&mut stream)?;
    if port != PORT {
        return Err(io::Error::other("unexpected benchmark destination"));
    }
    let mut request = [0; 9];
    stream.read_exact(&mut request)?;
    let bytes = usize::try_from(u64::from_be_bytes(request[1..].try_into().unwrap()))
        .map_err(io::Error::other)?;
    if !(1..=MAX_BYTES).contains(&bytes) {
        return Err(io::Error::other("benchmark transfer exceeds its limit"));
    }
    stream.write_all(&[READY])?;
    let mut started = [0];
    stream.read_exact(&mut started)?;
    if started != [READY] {
        return Err(io::Error::other("benchmark start marker missing"));
    }
    let hash = match request[0] {
        b'U' => {
            let hash = receive_payload(&mut stream, bytes)?;
            eof(&mut stream)?;
            hash
        }
        b'D' => send_payload(&mut stream, bytes)?,
        _ => return Err(io::Error::other("invalid benchmark direction")),
    };
    stream.write_all(hash.as_bytes())?;
    stream.shutdown(Shutdown::Write)?;
    Ok(())
}

pub fn peer_main() {
    super::assert_private_namespace();
    let peer = super::support::Server::spawn(|stream| {
        peer_connection(stream).expect("benchmark peer transfer");
    });
    let bootstrap = super::tun_peer::BootstrapDns::new();
    println!("{} {}", peer.address, bootstrap.address());
    std::io::stdout().flush().unwrap();
    let _ = std::io::stdin().read(&mut [0]);
}

pub fn client_main() {
    super::assert_private_namespace();
    let options = Options::from_args().expect("benchmark client options");
    let ipv6 = std::env::args().any(|arg| arg == "--ipv6");
    let download = std::env::args().any(|arg| arg == "--download");
    println!("ready");
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_exact(&mut [0]).unwrap();
    let destination: SocketAddr = if ipv6 {
        format!("[2001:db8:2::10]:{PORT}")
    } else {
        format!("203.0.113.10:{PORT}")
    }
    .parse()
    .unwrap();
    let mut stream = TcpStream::connect_timeout(&destination, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut request = vec![if download { b'D' } else { b'U' }];
    request.extend_from_slice(&(options.bytes as u64).to_be_bytes());
    stream.write_all(&request).unwrap();
    let mut ready = [0];
    stream.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [READY]);
    let start = Instant::now();
    stream.write_all(&[READY]).unwrap();
    let hash = if download {
        receive_payload(&mut stream, options.bytes).unwrap()
    } else {
        let hash = send_payload(&mut stream, options.bytes).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        hash
    };
    let mut expected = [0; 32];
    stream.read_exact(&mut expected).unwrap();
    assert_eq!(hash.as_bytes(), &expected, "TUN payload digest mismatch");
    eof(&mut stream).unwrap();
    let elapsed = start.elapsed();
    println!(
        "{}",
        json!({
            "family": if ipv6 { "ipv6" } else { "ipv4" },
            "direction": if download { "download" } else { "upload" },
            "bytes": options.bytes,
            "payload_elapsed_seconds": elapsed.as_secs_f64(),
            "payload_mib_per_second": options.bytes as f64 / MIB as f64 / elapsed.as_secs_f64(),
            "blake3": hash.to_hex().to_string(),
        })
    );
}

struct Usage {
    raw: libc::rusage,
    process: aerobox_test_support::measure::ProcessUsage,
}

impl Usage {
    fn sample() -> Self {
        let mut raw = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: getrusage initializes its output on a successful return.
        assert_eq!(
            unsafe { libc::getrusage(libc::RUSAGE_SELF, raw.as_mut_ptr()) },
            0
        );
        Self {
            raw: unsafe { raw.assume_init() },
            process: aerobox_test_support::measure::process_usage(std::process::id()).unwrap(),
        }
    }
}

fn micros(value: libc::timeval) -> i64 {
    value.tv_sec * 1_000_000 + value.tv_usec
}

pub fn run(options: Options) -> Value {
    let mut samples = Vec::new();
    for ipv6 in [false, true] {
        for download in [false, true] {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--bench-client", "--bench-tun"])
                .arg(format!("--bytes={}", options.bytes))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
            if ipv6 {
                command.arg("--ipv6");
            }
            if download {
                command.arg("--download");
            }
            let mut child = OwnedChild::spawn(&mut command);
            let mut output = std::io::BufReader::new(child.0.stdout.take().unwrap());
            let mut line = String::new();
            output.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "ready");
            let before = Usage::sample();
            let start = Instant::now();
            child.0.stdin.as_mut().unwrap().write_all(&[READY]).unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let elapsed = start.elapsed();
            let after = Usage::sample();
            assert!(child.0.wait().unwrap().success());
            let mut sample: Value = serde_json::from_str(&line).expect("benchmark client metrics");
            sample["app"] = json!({
                "measurement_elapsed_seconds": elapsed.as_secs_f64(),
                "user_cpu_us": micros(after.raw.ru_utime) - micros(before.raw.ru_utime),
                "system_cpu_us": micros(after.raw.ru_stime) - micros(before.raw.ru_stime),
                "rss_before_kib": before.process.rss_kib,
                "rss_after_kib": after.process.rss_kib,
                "peak_rss_process_lifetime_kib": after.raw.ru_maxrss,
                "fds_before": before.process.fds,
                "fds_after": after.process.fds,
                "voluntary_context_switches": after.raw.ru_nvcsw - before.raw.ru_nvcsw,
                "involuntary_context_switches": after.raw.ru_nivcsw - before.raw.ru_nivcsw,
            });
            samples.push(sample);
        }
    }
    json!({
        "kind": "aerobox_tun_baseline",
        "schema_version": 1,
        "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "bytes_per_direction_per_family": options.bytes,
        "total_payload_bytes": options.bytes * 4,
        "isolation": "private user/network/mount namespaces; synthetic SOCKS peer; no external traffic",
        "cpu_scope": "application process including its runtime threads; excludes broker, traffic client and SOCKS peer processes",
        "scheduling_metric": "voluntary context switches approximate scheduling activity; they are not an exact wakeup count",
        "comparison": "compare repeated samples with the same build profile, transfer size and machine; debug and release are not interchangeable",
        "samples": samples,
    })
}

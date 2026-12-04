//! GNOME desktop integration. Proxy writes use GSettings and restore only the
//! keys changed by AeroBox.

use anyhow::{Context, Result, ensure};
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path};

use crate::model::{atomic_write, config_home};

pub const APP_ID: &str = "io.github.imengying.AeroBoxForLinux";

mod proxy;
pub use proxy::{ProxySnapshot, enable_proxy, recover_proxy, verify_proxy};

fn desktop_entry(exe: &Path, autostart: bool) -> Result<String> {
    let path = exe.to_str().context("程序路径不是 UTF-8")?;
    ensure!(
        !path.contains(['\r', '\n', '=']),
        "桌面启动器路径不能包含换行或等号"
    );
    let mut quoted = String::new();
    for ch in path.chars() {
        match ch {
            // Desktop Entry strings are unescaped before Exec argument parsing.
            '\\' => quoted.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                quoted.push_str("\\\\");
                quoted.push(ch);
            }
            '%' => quoted.push_str("%%"),
            _ => quoted.push(ch),
        }
    }
    // GIO validates the executable before expanding %% field codes. Passing a
    // percent-containing path to env keeps that validation and actual launch valid.
    let command = if path.contains('%') {
        format!("/usr/bin/env \"{quoted}\"")
    } else {
        format!("\"{quoted}\"")
    };
    let mut text = format!(
        "[Desktop Entry]\nType=Application\nName=AeroBox\nComment=Native proxy client for GNOME\nComment[zh_CN]=GNOME 代理客户端\nExec={command}\nIcon={APP_ID}\nTerminal=false\nCategories=Network;Settings;\nOnlyShowIn=GNOME;\nStartupNotify=true\nStartupWMClass={APP_ID}\nSingleMainWindow=true\n"
    );
    if autostart {
        text.push_str("X-GNOME-Autostart-enabled=true\n");
    }
    Ok(text)
}

/// Called while the service's operation lock protects the corresponding state
/// transaction. A failed commit restores the actual file, including its mode.
pub(crate) fn with_autostart<T>(enabled: bool, commit: impl FnOnce() -> Result<T>) -> Result<T> {
    let path = config_home()?
        .join("autostart")
        .join(format!("{APP_ID}.desktop"));
    let applied = if enabled {
        let exe = env::current_exe()?.canonicalize()?;
        Some(AutostartFile {
            bytes: desktop_entry(&exe, true)?.into_bytes(),
            mode: 0o600,
        })
    } else {
        None
    };
    autostart_transaction(&path, applied, commit)
}

#[derive(Eq, PartialEq)]
struct AutostartFile {
    bytes: Vec<u8>,
    mode: u32,
}

impl AutostartFile {
    fn read(path: &Path) -> Result<Option<Self>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        ensure!(metadata.is_file(), "登录启动项不是普通文件");
        Ok(Some(Self {
            bytes: fs::read(path)?,
            mode: metadata.permissions().mode() & 0o777,
        }))
    }

    fn write(path: &Path, value: Option<&Self>) -> Result<()> {
        if let Some(value) = value {
            atomic_write(path, &value.bytes, value.mode)
        } else {
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
    }
}

fn autostart_transaction<T>(
    path: &Path,
    applied: Option<AutostartFile>,
    commit: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let previous = AutostartFile::read(path).context("无法读取登录启动项")?;
    if previous == applied {
        return commit();
    }
    AutostartFile::write(path, applied.as_ref()).context("无法更改登录启动项")?;
    match commit() {
        Ok(value) => Ok(value),
        Err(error) => {
            let restored = (|| -> Result<()> {
                ensure!(
                    AutostartFile::read(path)? == applied,
                    "登录启动项已被外部修改，保留外部更改"
                );
                AutostartFile::write(path, previous.as_ref())
            })();
            match restored {
                Ok(()) => Err(error.context("应用更改未保存，登录启动项已恢复")),
                Err(restore) => {
                    Err(error.context(format!("应用更改未保存；恢复登录启动项失败：{restore:#}")))
                }
            }
        }
    }
}

pub fn autostart_enabled() -> bool {
    config_home().is_ok_and(|dir| {
        dir.join("autostart")
            .join(format!("{APP_ID}.desktop"))
            .is_file()
    })
}

pub fn install_desktop(prefix: &Path) -> Result<()> {
    let prefix = if prefix.is_absolute() {
        prefix.to_owned()
    } else {
        env::current_dir()?.join(prefix)
    };
    let exe = prefix.join("bin/AeroBox");
    let desktop = prefix
        .join("share/applications")
        .join(format!("{APP_ID}.desktop"));
    atomic_write(&desktop, desktop_entry(&exe, false)?.as_bytes(), 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        process::Command,
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn autostart_rollback_preserves_external_changes_and_reports_failed_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("autostart.desktop");
        for directory in [false, true] {
            fs::write(&path, b"original entry").unwrap();
            let error = autostart_transaction(
                &path,
                Some(AutostartFile {
                    bytes: b"application entry".to_vec(),
                    mode: 0o600,
                }),
                || -> Result<()> {
                    if directory {
                        fs::remove_file(&path)?;
                        fs::create_dir(&path)?;
                    } else {
                        fs::write(&path, b"external entry")?;
                    }
                    anyhow::bail!("state write refused")
                },
            )
            .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("state write refused"), "{message}");
            assert!(message.contains("恢复登录启动项失败"), "{message}");
            if directory {
                assert!(path.is_dir());
                fs::remove_dir(&path).unwrap();
            } else {
                assert!(message.contains("保留外部更改"), "{message}");
                assert_eq!(fs::read(&path).unwrap(), b"external entry");
            }
        }
    }

    #[test]
    fn desktop_entry_keeps_paths_quoted_and_escapes_field_codes() {
        let entry = desktop_entry(Path::new("/tmp/a b/100%/$`\"\\/AeroBox"), false).unwrap();
        assert!(
            entry.contains("Exec=/usr/bin/env \"/tmp/a b/100%%/\\\\$\\\\`\\\\\"\\\\\\\\/AeroBox\"")
        );
        assert!(entry.lines().any(|line| line == "Name=AeroBox"));
        assert!(entry.lines().any(|line| line == "OnlyShowIn=GNOME;"));
        assert!(
            entry
                .lines()
                .any(|line| line == "Icon=io.github.imengying.AeroBoxForLinux")
        );
        assert!(desktop_entry(Path::new("/tmp/new\nline/AeroBox"), false).is_err());
    }

    #[test]
    fn installed_desktop_launches_executable_under_quoted_prefix() {
        let temp = tempfile::tempdir().unwrap();
        let prefix = temp.path().join("space $`\"\\ 100% prefix");
        let bin = prefix.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("AeroBox");
        fs::write(
            &exe,
            "#!/bin/sh\nprintf '%s' \"$0\" > \"$(dirname \"$0\")/invoked\"\n",
        )
        .unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        install_desktop(&prefix).unwrap();
        let file = prefix
            .join("share/applications")
            .join(format!("{APP_ID}.desktop"));
        let output = Command::new("timeout")
            .args(["5s", "gio", "launch", file.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let marker = bin.join("invoked");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !marker.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fs::read_to_string(marker).unwrap(), exe.to_string_lossy());
    }
}

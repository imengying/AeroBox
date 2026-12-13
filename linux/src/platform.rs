//! Linux desktop integration (desktop entry, autostart, system proxy, and desktop font scale).
//! Proxy writes use GSettings/dconf and restore only the keys changed by AeroBox.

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
        "[Desktop Entry]\nType=Application\nName=AeroBox\nComment=Native Rust proxy client\nComment[zh_CN]=AeroBox 代理客户端\nExec={command}\nIcon={APP_ID}\nTerminal=false\nCategories=Network;Settings;\nStartupNotify=true\nStartupWMClass={APP_ID}\nSingleMainWindow=true\n"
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

/// Detect the user's configured desktop UI font size in 96-DPI logical pixels.
/// Supports GNOME (`gsettings`) and KDE Plasma (`~/.config/kdeglobals`),
/// falling back to 14.0 px (10.5 pt).
pub fn system_font_px() -> f32 {
    if let Some(px) = detect_gnome_font_px() {
        return px;
    }
    if let Some(px) = detect_kde_font_px() {
        return px;
    }
    14.0
}

fn detect_gnome_font_px() -> Option<f32> {
    let font_pt = std::process::Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "font-name"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| parse_gnome_font_pt(&String::from_utf8_lossy(&out.stdout)))?;
    let text_scale = std::process::Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "text-scaling-factor"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<f32>()
                .ok()
        })
        .filter(|s| (0.5..=3.0).contains(s))
        .unwrap_or(1.0);
    Some((font_pt * (4.0 / 3.0) * text_scale).clamp(11.0, 26.0))
}

fn detect_kde_font_px() -> Option<f32> {
    let path = config_home().ok()?.join("kdeglobals");
    let content = fs::read_to_string(path).ok()?;
    let pt = parse_kde_font_pt(&content)?;
    Some((pt * (4.0 / 3.0)).clamp(11.0, 26.0))
}

fn parse_gnome_font_pt(raw: &str) -> Option<f32> {
    let trimmed = raw.trim().trim_matches('\'');
    trimmed
        .split_whitespace()
        .last()?
        .parse::<f32>()
        .ok()
        .filter(|pt| (7.0..=24.0).contains(pt))
}

fn parse_kde_font_pt(kdeglobals: &str) -> Option<f32> {
    let mut in_general = false;
    for line in kdeglobals.lines().map(str::trim) {
        if line.starts_with('[') && line.ends_with(']') {
            in_general = line == "[General]";
            continue;
        }
        if in_general && let Some(value) = line.strip_prefix("font=") {
            // Qt font string: "Noto Sans,10,-1,5,400,0,0,0,0,0,0,0,0,0,0,1"
            let pt = value.split(',').nth(1)?.trim().parse::<f32>().ok()?;
            if (7.0..=24.0).contains(&pt) {
                return Some(pt);
            }
        }
    }
    None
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

    #[test]
    fn desktop_font_parsers_handle_gnome_and_kde_formats() {
        assert_eq!(parse_gnome_font_pt("'Cantarell 11'\n"), Some(11.0));
        assert_eq!(parse_gnome_font_pt("'Noto Sans CJK SC 10.5'"), Some(10.5));
        assert_eq!(parse_gnome_font_pt("'Invalid'"), None);
        let kde = "[ColorEffects:Disabled]\nfont=Ignored,20\n[General]\nfont=Noto Sans,12,-1,5,400,0,0,0,0,0\n";
        assert_eq!(parse_kde_font_pt(kde), Some(12.0));
    }
}

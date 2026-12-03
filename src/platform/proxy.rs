//! GSettings proxy ownership, with a write-ahead recovery record.
use anyhow::{Context, Result, ensure};
use gio::prelude::*;
use gtk::{gio, glib};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Read,
    num::NonZeroU16,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
};

const ROOT: &str = "org.gnome.system.proxy";
const RECORD: &str = "desktop-proxy.json";

fn keys() -> [(&'static str, &'static str); 10] {
    [
        ("org.gnome.system.proxy.http", "host"),
        ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"),
        ("org.gnome.system.proxy.https", "port"),
        ("org.gnome.system.proxy.socks", "host"),
        ("org.gnome.system.proxy.socks", "port"),
        ("org.gnome.system.proxy.http", "use-authentication"),
        (ROOT, "use-same-proxy"),
        (ROOT, "ignore-hosts"),
        (ROOT, "mode"),
    ]
}

fn desired(key: &str, port: NonZeroU16) -> glib::Variant {
    match key {
        "host" => "127.0.0.1".to_variant(),
        "port" => i32::from(port.get()).to_variant(),
        "use-authentication" | "use-same-proxy" => false.to_variant(),
        "ignore-hosts" => ["localhost", "127.0.0.1", "::1"].to_variant(),
        "mode" => "manual".to_variant(),
        _ => unreachable!(),
    }
}

struct DesktopSettings {
    groups: HashMap<String, gio::Settings>,
}

impl DesktopSettings {
    fn new(backend: Option<&gio::SettingsBackend>) -> Result<Self> {
        let source = gio::SettingsSchemaSource::default().context("桌面 GSettings 架构不可用")?;
        let schema = source.lookup(ROOT, true).context("缺少系统代理设置架构")?;
        let root = gio::Settings::new_full(&schema, backend, None);
        // Children inherit the parent's delayed backend. A single apply sends
        // mode and all endpoints to dconf atomically, without transient mixes.
        root.delay();
        let mut groups = HashMap::from([(ROOT.to_owned(), root.clone())]);
        for (name, key) in keys() {
            let schema = source
                .lookup(name, true)
                .with_context(|| format!("缺少桌面设置架构 {name}"))?;
            ensure!(schema.has_key(key), "桌面设置缺少 {name}/{key}");
            if name != ROOT && !groups.contains_key(name) {
                let child = name.strip_prefix("org.gnome.system.proxy.").unwrap();
                ensure!(
                    root.list_children().iter().any(|name| name == child),
                    "系统代理设置缺少 {child}"
                );
                groups.insert(name.to_owned(), root.child(child));
            }
        }
        Ok(Self { groups })
    }

    fn session_ready() -> Result<()> {
        let connection = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
            .context("无法连接桌面设置会话")?;
        // GSettings setters only report writability. Ensure the real dconf
        // writer is reachable before relying on its asynchronous backend.
        connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "StartServiceByName",
                Some(&("ca.desrt.dconf", 0u32).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                5000,
                gio::Cancellable::NONE,
            )
            .context("桌面设置服务不可用")?;
        Ok(())
    }

    fn value(&self, entry: &Entry) -> glib::Variant {
        self.groups[&entry.schema].value(&entry.key)
    }

    fn parse(&self, entry: &Entry, text: &str) -> Result<glib::Variant> {
        let schema = self.groups[&entry.schema]
            .settings_schema()
            .context("桌面设置架构不可用")?;
        let key = schema.key(&entry.key);
        let value = glib::Variant::parse(Some(&key.value_type()), text)
            .context("系统代理恢复记录的值无效")?;
        ensure!(key.range_check(&value), "系统代理恢复记录的值超出范围");
        Ok(value)
    }

    fn capture(&self, port: NonZeroU16) -> Result<Record> {
        let mut entries = Vec::new();
        for (schema, key) in keys() {
            let settings = &self.groups[schema];
            ensure!(
                settings.is_writable(key),
                "系统代理设置不可写：{schema}/{key}"
            );
            entries.push(Entry {
                schema: schema.into(),
                key: key.into(),
                before: settings
                    .user_value(key)
                    .map(|value| value.print(true).into()),
                effective_before: settings.value(key).print(true).into(),
                applied: desired(key, port).print(true).into(),
            });
        }
        Ok(Record {
            id: uuid::Uuid::new_v4().to_string(),
            phase: Phase::Applying,
            entries,
        })
    }

    fn apply(&self, record: &Record) -> Result<()> {
        self.transaction(|| {
            for entry in &record.entries {
                self.groups[&entry.schema]
                    .set_value(&entry.key, &self.parse(entry, &entry.applied)?)
                    .with_context(|| format!("系统代理设置失败：{}/{}", entry.schema, entry.key))?;
            }
            Ok(())
        })?;
        for entry in &record.entries {
            ensure!(
                self.value(entry) == self.parse(entry, &entry.applied)?,
                "系统代理设置未生效"
            );
        }
        Ok(())
    }

    fn transaction(&self, stage: impl FnOnce() -> Result<()>) -> Result<()> {
        let root = &self.groups[ROOT];
        if let Err(error) = stage() {
            root.revert();
            return Err(error);
        }
        root.apply();
        gio::Settings::sync();
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Applying,
    Active,
    Restoring,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    schema: String,
    key: String,
    before: Option<String>,
    effective_before: String,
    applied: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    phase: Phase,
    entries: Vec<Entry>,
}

impl Record {
    fn validate(&self, desktop: &DesktopSettings) -> Result<()> {
        ensure!(self.entries.len() == keys().len(), "系统代理恢复记录不完整");
        for (entry, (schema, key)) in self.entries.iter().zip(keys()) {
            ensure!(
                entry.schema == schema && entry.key == key,
                "系统代理恢复记录包含未知设置"
            );
            desktop.parse(entry, &entry.effective_before)?;
            desktop.parse(entry, &entry.applied)?;
            if let Some(before) = &entry.before {
                desktop.parse(entry, before)?;
            }
        }
        Ok(())
    }

    fn save(&self, path: &Path) -> Result<()> {
        crate::model::atomic_write(path, &serde_json::to_vec(self)?, 0o600)?;
        File::open(path.parent().context("恢复记录没有目录")?)?.sync_all()?;
        Ok(())
    }
}

/// The lease also protects the period after a recovery record was written but
/// before proxy activation finished. A second application cannot recover it.
#[derive(Debug)]
pub struct ProxySnapshot {
    path: PathBuf,
    id: String,
    _lease: File,
}

impl ProxySnapshot {
    pub fn restore(&self) -> Result<()> {
        if !self.path.exists() {
            return Ok(());
        }
        DesktopSettings::session_ready()?;
        let desktop = DesktopSettings::new(None)?;
        restore_record(&self.path, Some(&self.id), &desktop)
    }
}

fn acquire(directory: &Path) -> Result<Option<File>> {
    fs::create_dir_all(directory)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join("desktop-proxy.lock"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(error.into());
    }
    Ok(Some(file))
}

fn read_record(path: &Path) -> Result<Record> {
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .take(65_537)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65_536, "系统代理恢复记录过大");
    serde_json::from_slice(&bytes).context("系统代理恢复记录损坏，已保留原文件")
}

fn remove_record(path: &Path) -> Result<()> {
    fs::remove_file(path)?;
    File::open(path.parent().context("恢复记录没有目录")?)?.sync_all()?;
    Ok(())
}

fn restore_record(path: &Path, owner: Option<&str>, desktop: &DesktopSettings) -> Result<()> {
    let mut record = read_record(path)?;
    ensure!(
        owner.is_none_or(|owner| record.id == owner),
        "系统代理恢复记录的所有者已改变"
    );
    record.validate(desktop)?;
    for entry in &record.entries {
        let current = desktop.value(entry);
        let applied = desktop.parse(entry, &entry.applied)?;
        let before = desktop.parse(entry, &entry.effective_before)?;
        if current != applied && (record.phase == Phase::Active || current != before) {
            // Proxy mode and endpoints form one setting. Restoring mode=none
            // while a user has installed another manual proxy would disable it.
            // Relinquish the whole bundle when external edits are detected.
            return remove_record(path);
        }
    }
    record.phase = Phase::Restoring;
    record.save(path)?;
    desktop.transaction(|| {
        for entry in record.entries.iter().rev() {
            let settings = &desktop.groups[&entry.schema];
            ensure!(
                settings.is_writable(&entry.key),
                "系统代理恢复设置不可写：{}/{}",
                entry.schema,
                entry.key
            );
            if let Some(before) = &entry.before {
                settings.set_value(&entry.key, &desktop.parse(entry, before)?)?;
            } else {
                settings.reset(&entry.key);
            }
        }
        Ok(())
    })?;
    for entry in &record.entries {
        let current = desktop.groups[&entry.schema].user_value(&entry.key);
        let expected = entry
            .before
            .as_deref()
            .map(|before| desktop.parse(entry, before))
            .transpose()?;
        ensure!(current == expected, "系统代理恢复未生效，已保留恢复记录");
    }
    remove_record(path)
}

fn recovery_directory() -> Result<PathBuf> {
    let directory = if let Some(path) =
        std::env::var_os("XDG_STATE_HOME").filter(|path| Path::new(path).is_absolute())
    {
        PathBuf::from(path)
    } else {
        PathBuf::from(std::env::var_os("HOME").context("HOME 未设置")?).join(".local/state")
    };
    Ok(directory.join("AeroBoxForLinux"))
}

pub fn enable_proxy(port: NonZeroU16) -> Result<ProxySnapshot> {
    let directory = recovery_directory()?;
    let lease = acquire(&directory)?.context("另一个 AeroBox 实例仍在管理系统代理")?;
    DesktopSettings::session_ready()?;
    let desktop = DesktopSettings::new(None)?;
    enable_with(port, &directory, lease, &desktop)
}

fn enable_with(
    port: NonZeroU16,
    directory: &Path,
    lease: File,
    desktop: &DesktopSettings,
) -> Result<ProxySnapshot> {
    let path = directory.join(RECORD);
    if path.exists() {
        restore_record(&path, None, desktop)?;
    }
    let mut record = desktop.capture(port)?;
    record.save(&path)?;
    let snapshot = ProxySnapshot {
        path,
        id: record.id.clone(),
        _lease: lease,
    };
    let result = desktop.apply(&record).and_then(|()| {
        record.phase = Phase::Active;
        record.save(&snapshot.path)
    });
    if let Err(error) = result {
        return match restore_record(&snapshot.path, Some(&snapshot.id), desktop) {
            Ok(()) => Err(error),
            Err(restore) => Err(error.context(format!("恢复系统代理失败：{restore:#}"))),
        };
    }
    Ok(snapshot)
}

/// Returns true when an abandoned record was handled. Existing owners and
/// sessions that never changed the system proxy do not touch desktop settings.
pub fn recover_proxy() -> Result<bool> {
    let directory = recovery_directory()?;
    let path = directory.join(RECORD);
    if !path.exists() {
        return Ok(false);
    }
    let Some(_lease) = acquire(&directory)? else {
        return Ok(false);
    };
    if !path.exists() {
        return Ok(false);
    }
    DesktopSettings::session_ready()?;
    restore_record(&path, None, &DesktopSettings::new(None)?)?;
    Ok(true)
}

pub fn verify_proxy(port: NonZeroU16) -> Result<bool> {
    let desktop = DesktopSettings::new(None)?;
    Ok(keys()
        .into_iter()
        .all(|(schema, key)| desktop.groups[schema].value(key) == desired(key, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop() -> DesktopSettings {
        DesktopSettings::new(Some(&gio::memory_settings_backend_new())).unwrap()
    }

    #[test]
    fn gio_proxy_roundtrip_uses_an_isolated_dconf_session() {
        const TEST: &str =
            "platform::proxy::tests::gio_proxy_roundtrip_uses_an_isolated_dconf_session";
        const CHILD: &str = "AEROBOX_PROXY_GIO_TEST";
        if std::env::var_os(CHILD).is_none() {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::tempdir().unwrap();
            for name in ["config", "state", "data", "cache", "runtime"] {
                let path = directory.path().join(name);
                fs::create_dir(&path).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let output_file = directory.path().join("output");
            let error_file = directory.path().join("errors");
            let status = std::process::Command::new("timeout")
                .args(["--kill-after=2s", "30s", "dbus-run-session"])
                .arg("--")
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .env("XDG_CONFIG_HOME", directory.path().join("config"))
                .env("XDG_STATE_HOME", directory.path().join("state"))
                .env("XDG_DATA_HOME", directory.path().join("data"))
                .env("XDG_CACHE_HOME", directory.path().join("cache"))
                .env("XDG_RUNTIME_DIR", directory.path().join("runtime"))
                .env("GSETTINGS_BACKEND", "dconf")
                .env("GIO_USE_VFS", "local")
                .stdout(File::create(&output_file).unwrap())
                .stderr(File::create(&error_file).unwrap())
                .status()
                .unwrap();
            let output = std::process::Output {
                status,
                stdout: fs::read(output_file).unwrap(),
                stderr: fs::read(error_file).unwrap(),
            };
            aerobox_test_support::isolated::assert_one_test_passed(&output);
            return;
        }
        DesktopSettings::session_ready().unwrap();
        let desktop = DesktopSettings::new(None).unwrap();
        desktop
            .transaction(|| {
                desktop.groups[ROOT].set_string("mode", "auto")?;
                Ok(())
            })
            .unwrap();
        let before = values(&desktop);
        let port = NonZeroU16::new(2080).unwrap();
        let snapshot = enable_proxy(port).unwrap();
        assert!(verify_proxy(port).unwrap());
        assert!(!recover_proxy().unwrap());
        drop(snapshot);
        assert!(recover_proxy().unwrap());
        assert_eq!(values(&DesktopSettings::new(None).unwrap()), before);
        assert!(!recover_proxy().unwrap());
    }

    fn values(desktop: &DesktopSettings) -> Vec<Option<glib::Variant>> {
        keys()
            .into_iter()
            .map(|(schema, key)| desktop.groups[schema].user_value(key))
            .collect()
    }

    #[test]
    fn proxy_lease_and_recovery_restore_explicit_values_and_schema_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let desktop = desktop();
        desktop
            .transaction(|| {
                desktop.groups[ROOT].set_string("mode", "auto")?;
                desktop.groups["org.gnome.system.proxy.http"].set_int("port", 9090)?;
                Ok(())
            })
            .unwrap();
        let before = values(&desktop);
        let snapshot = enable_with(
            NonZeroU16::new(2080).unwrap(),
            directory.path(),
            acquire(directory.path()).unwrap().unwrap(),
            &desktop,
        )
        .unwrap();
        assert_eq!(desktop.groups[ROOT].string("mode"), "manual");
        assert_eq!(
            desktop.groups["org.gnome.system.proxy.http"].int("port"),
            2080
        );
        assert!(acquire(directory.path()).unwrap().is_none());
        drop(snapshot); // Simulate process death; the durable record remains.
        let _lease = acquire(directory.path()).unwrap().unwrap();
        restore_record(&directory.path().join(RECORD), None, &desktop).unwrap();
        assert_eq!(values(&desktop), before);
        assert!(!directory.path().join(RECORD).exists());
    }

    #[test]
    fn recovery_handles_interrupted_apply_and_restore_without_erasing_external_edits() {
        for phase in [Phase::Applying, Phase::Active, Phase::Restoring] {
            for external in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let path = directory.path().join(RECORD);
                let desktop = desktop();
                let before = values(&desktop);
                let mut record = desktop.capture(NonZeroU16::new(2080).unwrap()).unwrap();
                record.phase = phase;
                record.save(&path).unwrap();
                desktop.apply(&record).unwrap();
                if phase != Phase::Active {
                    desktop
                        .transaction(|| {
                            desktop.groups["org.gnome.system.proxy.http"].reset("host");
                            Ok(())
                        })
                        .unwrap();
                }
                if external {
                    desktop
                        .transaction(|| {
                            desktop.groups["org.gnome.system.proxy.https"]
                                .set_string("host", "user.example")?;
                            Ok(())
                        })
                        .unwrap();
                }
                let changed = values(&desktop);
                restore_record(&path, None, &desktop).unwrap();
                assert_eq!(values(&desktop), if external { changed } else { before });
                assert!(!path.exists());
            }
        }
    }

    #[test]
    fn corrupted_or_foreign_recovery_records_cannot_change_desktop_settings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(RECORD);
        let desktop = desktop();
        let before = values(&desktop);
        let mut record = desktop.capture(NonZeroU16::new(2080).unwrap()).unwrap();
        record.save(&path).unwrap();
        assert!(restore_record(&path, Some("another-owner"), &desktop).is_err());
        record.entries[0].key = "unknown".into();
        record.save(&path).unwrap();
        assert!(restore_record(&path, None, &desktop).is_err());
        assert_eq!(values(&desktop), before);
        assert!(path.exists());
    }
}

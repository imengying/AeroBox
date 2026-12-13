//! Desktop system proxy ownership via gsettings/dconf, with a write-ahead recovery record.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    num::NonZeroU16,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const ROOT: &str = "org.gnome.system.proxy";
const RECORD: &str = "desktop-proxy.json";

#[derive(Clone, Copy)]
struct KeySpec {
    schema: &'static str,
    key: &'static str,
    dconf_section: &'static str,
    dconf_path: &'static str,
}

const KEYS: [KeySpec; 10] = [
    KeySpec {
        schema: "org.gnome.system.proxy.http",
        key: "host",
        dconf_section: "http",
        dconf_path: "/system/proxy/http/host",
    },
    KeySpec {
        schema: "org.gnome.system.proxy.http",
        key: "port",
        dconf_section: "http",
        dconf_path: "/system/proxy/http/port",
    },
    KeySpec {
        schema: "org.gnome.system.proxy.https",
        key: "host",
        dconf_section: "https",
        dconf_path: "/system/proxy/https/host",
    },
    KeySpec {
        schema: "org.gnome.system.proxy.https",
        key: "port",
        dconf_section: "https",
        dconf_path: "/system/proxy/https/port",
    },
    KeySpec {
        schema: "org.gnome.system.proxy.socks",
        key: "host",
        dconf_section: "socks",
        dconf_path: "/system/proxy/socks/host",
    },
    KeySpec {
        schema: "org.gnome.system.proxy.socks",
        key: "port",
        dconf_section: "socks",
        dconf_path: "/system/proxy/socks/port",
    },
    KeySpec {
        schema: "org.gnome.system.proxy.http",
        key: "use-authentication",
        dconf_section: "http",
        dconf_path: "/system/proxy/http/use-authentication",
    },
    KeySpec {
        schema: ROOT,
        key: "use-same-proxy",
        dconf_section: "/",
        dconf_path: "/system/proxy/use-same-proxy",
    },
    KeySpec {
        schema: ROOT,
        key: "ignore-hosts",
        dconf_section: "/",
        dconf_path: "/system/proxy/ignore-hosts",
    },
    KeySpec {
        schema: ROOT,
        key: "mode",
        dconf_section: "/",
        dconf_path: "/system/proxy/mode",
    },
];

fn spec_for(schema: &str, key: &str) -> Option<&'static KeySpec> {
    KEYS.iter()
        .find(|spec| spec.schema == schema && spec.key == key)
}

fn desired(key: &str, port: NonZeroU16) -> String {
    match key {
        "host" => "'127.0.0.1'".into(),
        "port" => port.get().to_string(),
        "use-authentication" | "use-same-proxy" => "false".into(),
        "ignore-hosts" => "['localhost', '127.0.0.1', '::1']".into(),
        "mode" => "'manual'".into(),
        _ => unreachable!(),
    }
}

fn normalize_gvariant(value: &str) -> String {
    value.trim().replace(" ,", ",").to_owned()
}

fn validate_gvariant(key: &str, value: &str) -> Result<String> {
    let trimmed = value.trim();
    ensure!(!trimmed.is_empty(), "系统代理恢复记录的值无效");
    ensure!(
        !trimmed.contains(['\n', '\r']),
        "系统代理恢复记录的值包含非法换行"
    );
    match key {
        "port" => {
            let port: i32 = trimmed.parse().context("系统代理恢复记录的端口值无效")?;
            ensure!((0..=65_535).contains(&port), "系统代理恢复记录的值超出范围");
            Ok(port.to_string())
        }
        "use-authentication" | "use-same-proxy" => {
            ensure!(
                matches!(trimmed, "true" | "false"),
                "系统代理恢复记录的布尔值无效"
            );
            Ok(trimmed.to_owned())
        }
        "mode" => {
            ensure!(
                matches!(trimmed, "'none'" | "'manual'" | "'auto'"),
                "系统代理恢复记录的模式值超出范围"
            );
            Ok(trimmed.to_owned())
        }
        "host" => {
            ensure!(
                trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2,
                "系统代理恢复记录的主机值无效"
            );
            Ok(trimmed.to_owned())
        }
        "ignore-hosts" => {
            let body = trimmed.strip_prefix("@as ").unwrap_or(trimmed);
            ensure!(
                body.starts_with('[') && body.ends_with(']'),
                "系统代理恢复记录的忽略列表无效"
            );
            Ok(normalize_gvariant(trimmed))
        }
        _ => bail!("系统代理恢复记录包含未知设置"),
    }
}

trait ProxyBackend {
    fn is_writable(&self, spec: &KeySpec) -> Result<bool>;
    fn user_value(&self, spec: &KeySpec) -> Result<Option<String>>;
    fn effective_value(&self, spec: &KeySpec) -> Result<String>;
    fn apply_batch(&self, updates: &[(KeySpec, Option<String>)]) -> Result<()>;
}

struct GSettingsBackend {
    has_dconf: bool,
}

impl GSettingsBackend {
    fn open() -> Result<Self> {
        let output = Command::new("gsettings")
            .args(["get", ROOT, "mode"])
            .output()
            .context("无法调用 gsettings，请确认桌面已安装 gsettings")?;
        ensure!(
            output.status.success(),
            "桌面代理设置架构不可用：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let has_dconf = match Command::new("dconf")
            .args(["read", "/system/proxy/mode"])
            .output()
        {
            Ok(dconf) => {
                ensure!(
                    dconf.status.success(),
                    "桌面 dconf 服务不可用：{}",
                    String::from_utf8_lossy(&dconf.stderr).trim()
                );
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(err).context("无法调用 dconf"),
        };
        Ok(Self { has_dconf })
    }
}

impl ProxyBackend for GSettingsBackend {
    fn is_writable(&self, spec: &KeySpec) -> Result<bool> {
        let output = Command::new("gsettings")
            .args(["writable", spec.schema, spec.key])
            .output()
            .with_context(|| format!("读取代理设置可写状态失败：{}/{}", spec.schema, spec.key))?;
        ensure!(
            output.status.success(),
            "无法检查代理设置可写状态：{}/{}",
            spec.schema,
            spec.key
        );
        Ok(String::from_utf8_lossy(&output.stdout).trim() == "true")
    }

    fn user_value(&self, spec: &KeySpec) -> Result<Option<String>> {
        if !self.has_dconf {
            return Ok(Some(self.effective_value(spec)?));
        }
        let output = Command::new("dconf")
            .args(["read", spec.dconf_path])
            .output()
            .with_context(|| format!("读取代理设置失败：{}", spec.dconf_path))?;
        ensure!(
            output.status.success(),
            "读取代理设置失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(normalize_gvariant(&text)))
        }
    }

    fn effective_value(&self, spec: &KeySpec) -> Result<String> {
        let output = Command::new("gsettings")
            .args(["get", spec.schema, spec.key])
            .output()
            .with_context(|| format!("读取系统代理设置失败：{}/{}", spec.schema, spec.key))?;
        ensure!(
            output.status.success(),
            "读取系统代理设置失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(normalize_gvariant(&String::from_utf8_lossy(&output.stdout)))
    }

    fn apply_batch(&self, updates: &[(KeySpec, Option<String>)]) -> Result<()> {
        if !self.has_dconf {
            for (spec, value) in updates {
                let output = if let Some(value) = value {
                    Command::new("gsettings")
                        .args(["set", spec.schema, spec.key, value.as_str()])
                        .output()
                        .with_context(|| {
                            format!("写入系统代理失败：{}/{}", spec.schema, spec.key)
                        })?
                } else {
                    Command::new("gsettings")
                        .args(["reset", spec.schema, spec.key])
                        .output()
                        .with_context(|| {
                            format!("重置系统代理失败：{}/{}", spec.schema, spec.key)
                        })?
                };
                ensure!(
                    output.status.success(),
                    "系统代理更新失败（{}/{}）：{}",
                    spec.schema,
                    spec.key,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            return Ok(());
        }
        let mut sections: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        let mut resets = Vec::new();
        for (spec, value) in updates {
            if let Some(value) = value {
                sections
                    .entry(spec.dconf_section)
                    .or_default()
                    .push((spec.key, value.as_str()));
            } else {
                resets.push(spec.dconf_path);
            }
        }
        if !sections.is_empty() {
            let mut payload = String::new();
            for (section, items) in sections {
                payload.push('[');
                payload.push_str(section);
                payload.push_str("]\n");
                for (key, value) in items {
                    payload.push_str(key);
                    payload.push('=');
                    payload.push_str(value);
                    payload.push('\n');
                }
                payload.push('\n');
            }
            let mut child = Command::new("dconf")
                .args(["load", "/system/proxy/"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("无法启动 dconf 写入系统代理")?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(payload.as_bytes())?;
            }
            let output = child.wait_with_output()?;
            ensure!(
                output.status.success(),
                "系统代理写入失败：{}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        for path in resets {
            let output = Command::new("dconf")
                .args(["reset", path])
                .output()
                .with_context(|| format!("重置系统代理项失败：{path}"))?;
            ensure!(
                output.status.success(),
                "重置系统代理项失败：{}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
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
    fn validate(&self) -> Result<()> {
        ensure!(self.entries.len() == KEYS.len(), "系统代理恢复记录不完整");
        for (entry, spec) in self.entries.iter().zip(KEYS.iter()) {
            ensure!(
                entry.schema == spec.schema && entry.key == spec.key,
                "系统代理恢复记录包含未知设置"
            );
            validate_gvariant(&entry.key, &entry.effective_before)?;
            validate_gvariant(&entry.key, &entry.applied)?;
            if let Some(before) = &entry.before {
                validate_gvariant(&entry.key, before)?;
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

fn capture(desktop: &dyn ProxyBackend, port: NonZeroU16) -> Result<Record> {
    let mut entries = Vec::with_capacity(KEYS.len());
    for spec in KEYS {
        ensure!(
            desktop.is_writable(&spec)?,
            "系统代理设置不可写：{}/{}",
            spec.schema,
            spec.key
        );
        entries.push(Entry {
            schema: spec.schema.into(),
            key: spec.key.into(),
            before: desktop.user_value(&spec)?,
            effective_before: desktop.effective_value(&spec)?,
            applied: desired(spec.key, port),
        });
    }
    Ok(Record {
        id: uuid::Uuid::new_v4().to_string(),
        phase: Phase::Applying,
        entries,
    })
}

fn apply_record(desktop: &dyn ProxyBackend, record: &Record) -> Result<()> {
    let mut updates = Vec::with_capacity(record.entries.len());
    for entry in &record.entries {
        let spec = *spec_for(&entry.schema, &entry.key).context("未知代理设置项")?;
        let applied = validate_gvariant(&entry.key, &entry.applied)?;
        updates.push((spec, Some(applied)));
    }
    desktop.apply_batch(&updates)?;
    for entry in &record.entries {
        let spec = *spec_for(&entry.schema, &entry.key).context("未知代理设置项")?;
        let current = desktop.effective_value(&spec)?;
        let expected = validate_gvariant(&entry.key, &entry.applied)?;
        ensure!(current == expected, "系统代理设置未生效");
    }
    Ok(())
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
        let backend = GSettingsBackend::open()?;
        restore_record(&self.path, Some(&self.id), &backend)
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

fn restore_record(path: &Path, owner: Option<&str>, desktop: &dyn ProxyBackend) -> Result<()> {
    let mut record = read_record(path)?;
    ensure!(
        owner.is_none_or(|owner| record.id == owner),
        "系统代理恢复记录的所有者已改变"
    );
    record.validate()?;
    for entry in &record.entries {
        let spec = *spec_for(&entry.schema, &entry.key).context("未知代理设置项")?;
        let current = desktop.effective_value(&spec)?;
        let applied = validate_gvariant(&entry.key, &entry.applied)?;
        let before = validate_gvariant(&entry.key, &entry.effective_before)?;
        if current != applied && (record.phase == Phase::Active || current != before) {
            // Proxy mode and endpoints form one setting. Relinquish the whole
            // bundle when external edits are detected.
            return remove_record(path);
        }
    }
    record.phase = Phase::Restoring;
    record.save(path)?;
    let mut updates = Vec::with_capacity(record.entries.len());
    for entry in record.entries.iter().rev() {
        let spec = *spec_for(&entry.schema, &entry.key).context("未知代理设置项")?;
        ensure!(
            desktop.is_writable(&spec)?,
            "系统代理恢复设置不可写：{}/{}",
            entry.schema,
            entry.key
        );
        let value = entry
            .before
            .as_deref()
            .map(|before| validate_gvariant(&entry.key, before))
            .transpose()?;
        updates.push((spec, value));
    }
    desktop.apply_batch(&updates)?;
    for entry in &record.entries {
        let spec = *spec_for(&entry.schema, &entry.key).context("未知代理设置项")?;
        let current = desktop.user_value(&spec)?;
        let expected = entry
            .before
            .as_deref()
            .map(|before| validate_gvariant(&entry.key, before))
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
    let backend = GSettingsBackend::open()?;
    enable_with(port, &directory, lease, &backend)
}

fn enable_with(
    port: NonZeroU16,
    directory: &Path,
    lease: File,
    desktop: &dyn ProxyBackend,
) -> Result<ProxySnapshot> {
    let path = directory.join(RECORD);
    if path.exists() {
        restore_record(&path, None, desktop)?;
    }
    let mut record = capture(desktop, port)?;
    record.save(&path)?;
    let snapshot = ProxySnapshot {
        path,
        id: record.id.clone(),
        _lease: lease,
    };
    let result = apply_record(desktop, &record).and_then(|()| {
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
    let backend = GSettingsBackend::open()?;
    restore_record(&path, None, &backend)?;
    Ok(true)
}

pub fn verify_proxy(port: NonZeroU16) -> Result<bool> {
    let backend = GSettingsBackend::open()?;
    for spec in KEYS {
        if backend.effective_value(&spec)? != desired(spec.key, port) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MemoryBackend {
        values: Mutex<BTreeMap<(&'static str, &'static str), String>>,
    }

    impl MemoryBackend {
        fn new() -> Self {
            Self {
                values: Mutex::new(BTreeMap::new()),
            }
        }

        fn default_value(spec: &KeySpec) -> &'static str {
            match spec.key {
                "host" => "''",
                "port" => match spec.dconf_section {
                    "http" => "8080",
                    _ => "0",
                },
                "use-authentication" | "use-same-proxy" => "false",
                "ignore-hosts" => "['localhost', '127.0.0.1', '::1']",
                "mode" => "'none'",
                _ => unreachable!(),
            }
        }

        fn set(&self, schema: &'static str, key: &'static str, value: &str) {
            self.values
                .lock()
                .unwrap()
                .insert((schema, key), normalize_gvariant(value));
        }

        fn reset(&self, schema: &'static str, key: &'static str) {
            self.values.lock().unwrap().remove(&(schema, key));
        }

        fn snapshot(&self) -> Vec<Option<String>> {
            let map = self.values.lock().unwrap();
            KEYS.iter()
                .map(|spec| map.get(&(spec.schema, spec.key)).cloned())
                .collect()
        }
    }

    impl ProxyBackend for MemoryBackend {
        fn is_writable(&self, _spec: &KeySpec) -> Result<bool> {
            Ok(true)
        }

        fn user_value(&self, spec: &KeySpec) -> Result<Option<String>> {
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(&(spec.schema, spec.key))
                .cloned())
        }

        fn effective_value(&self, spec: &KeySpec) -> Result<String> {
            Ok(self
                .user_value(spec)?
                .unwrap_or_else(|| Self::default_value(spec).to_owned()))
        }

        fn apply_batch(&self, updates: &[(KeySpec, Option<String>)]) -> Result<()> {
            let mut map = self.values.lock().unwrap();
            for (spec, value) in updates {
                if let Some(value) = value {
                    map.insert((spec.schema, spec.key), value.clone());
                } else {
                    map.remove(&(spec.schema, spec.key));
                }
            }
            Ok(())
        }
    }

    #[test]
    fn gsettings_proxy_roundtrip_uses_an_isolated_dconf_session() {
        const TEST: &str =
            "platform::proxy::tests::gsettings_proxy_roundtrip_uses_an_isolated_dconf_session";
        const CHILD: &str = "AEROBOX_PROXY_GSETTINGS_TEST";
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
            let status = Command::new("timeout")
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
        let backend = GSettingsBackend::open().unwrap();
        let mode_spec = *spec_for(ROOT, "mode").unwrap();
        backend
            .apply_batch(&[(mode_spec, Some("'auto'".into()))])
            .unwrap();
        let before: Vec<_> = KEYS
            .iter()
            .map(|spec| backend.user_value(spec).unwrap())
            .collect();
        let port = NonZeroU16::new(2080).unwrap();
        let snapshot = enable_proxy(port).unwrap();
        assert!(verify_proxy(port).unwrap());
        assert!(!recover_proxy().unwrap());
        drop(snapshot);
        assert!(recover_proxy().unwrap());
        let after: Vec<_> = KEYS
            .iter()
            .map(|spec| backend.user_value(spec).unwrap())
            .collect();
        assert_eq!(after, before);
        assert!(!recover_proxy().unwrap());
    }

    #[test]
    fn proxy_lease_and_recovery_restore_explicit_values_and_schema_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let desktop = MemoryBackend::new();
        desktop.set(ROOT, "mode", "'auto'");
        desktop.set("org.gnome.system.proxy.http", "port", "9090");
        let before = desktop.snapshot();
        let snapshot = enable_with(
            NonZeroU16::new(2080).unwrap(),
            directory.path(),
            acquire(directory.path()).unwrap().unwrap(),
            &desktop,
        )
        .unwrap();
        assert_eq!(
            desktop
                .effective_value(spec_for(ROOT, "mode").unwrap())
                .unwrap(),
            "'manual'"
        );
        assert_eq!(
            desktop
                .effective_value(spec_for("org.gnome.system.proxy.http", "port").unwrap())
                .unwrap(),
            "2080"
        );
        assert!(acquire(directory.path()).unwrap().is_none());
        drop(snapshot);
        let _lease = acquire(directory.path()).unwrap().unwrap();
        restore_record(&directory.path().join(RECORD), None, &desktop).unwrap();
        assert_eq!(desktop.snapshot(), before);
        assert!(!directory.path().join(RECORD).exists());
    }

    #[test]
    fn recovery_handles_interrupted_apply_and_restore_without_erasing_external_edits() {
        for phase in [Phase::Applying, Phase::Active, Phase::Restoring] {
            for external in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let path = directory.path().join(RECORD);
                let desktop = MemoryBackend::new();
                let before = desktop.snapshot();
                let mut record = capture(&desktop, NonZeroU16::new(2080).unwrap()).unwrap();
                record.phase = phase;
                record.save(&path).unwrap();
                apply_record(&desktop, &record).unwrap();
                if phase != Phase::Active {
                    desktop.reset("org.gnome.system.proxy.http", "host");
                }
                if external {
                    desktop.set("org.gnome.system.proxy.https", "host", "'user.example'");
                }
                let changed = desktop.snapshot();
                restore_record(&path, None, &desktop).unwrap();
                assert_eq!(desktop.snapshot(), if external { changed } else { before });
                assert!(!path.exists());
            }
        }
    }

    #[test]
    fn corrupted_or_foreign_recovery_records_cannot_change_desktop_settings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(RECORD);
        let desktop = MemoryBackend::new();
        let before = desktop.snapshot();
        let mut record = capture(&desktop, NonZeroU16::new(2080).unwrap()).unwrap();
        record.save(&path).unwrap();
        assert!(restore_record(&path, Some("another-owner"), &desktop).is_err());
        record.entries[0].key = "unknown".into();
        record.save(&path).unwrap();
        assert!(restore_record(&path, None, &desktop).is_err());
        assert_eq!(desktop.snapshot(), before);
        assert!(path.exists());
    }
}

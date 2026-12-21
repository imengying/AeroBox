//! Bounded, private application diagnostics. Credentials are removed before
//! either the UI or the rotating files see a record.
use parking_lot::Mutex;
use regex::Regex;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::OnceLock,
};

const RECORDS: usize = 2000;
const FILE_LIMIT: u64 = 1024 * 1024;
const LINE_LIMIT: usize = 16 * 1024;

pub(crate) struct Logs(Mutex<Buffer>);
struct Buffer {
    lines: VecDeque<Record>,
    disk: Option<Disk>,
    level: log::LevelFilter,
    revision: u64,
}
struct Record {
    level: log::Level,
    text: String,
}
impl Record {
    fn from_line(line: &str) -> Self {
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or_default();
        let level = first
            .parse()
            .or_else(|_| words.next().unwrap_or_default().parse())
            .unwrap_or(log::Level::Info);
        Self {
            level,
            text: line.into(),
        }
    }
}
struct Disk {
    directory: PathBuf,
    file: File,
    length: u64,
}

fn open_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("log target is not a regular file"));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

impl Disk {
    fn open(directory: PathBuf) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(&directory)?;
        if !metadata.is_dir() {
            return Err(io::Error::other("log directory is not a directory"));
        }
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let file = open_file(&directory.join("AeroBox.log"))?;
        let length = file.metadata()?.len();
        Ok(Self {
            directory,
            file,
            length,
        })
    }
    fn append(&mut self, line: &str) -> io::Result<()> {
        if self.length + line.len() as u64 + 1 > FILE_LIMIT {
            for (from, to) in [
                ("AeroBox.log.1", "AeroBox.log.2"),
                ("AeroBox.log", "AeroBox.log.1"),
            ] {
                match fs::rename(self.directory.join(from), self.directory.join(to)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            self.file = open_file(&self.directory.join("AeroBox.log"))?;
            self.length = 0;
        }
        writeln!(self.file, "{line}")?;
        self.length += line.len() as u64 + 1;
        Ok(())
    }
    fn clear(&mut self) -> io::Result<()> {
        for suffix in [".1", ".2"] {
            match fs::remove_file(self.directory.join(format!("AeroBox.log{suffix}"))) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        self.file.set_len(0)?;
        self.length = 0;
        Ok(())
    }
}

impl Logs {
    pub fn new(data_directory: &Path, level: log::LevelFilter) -> Self {
        let mut lines = VecDeque::new();
        let disk = match Disk::open(data_directory.join("logs")) {
            Ok(disk) => {
                if disk.length <= FILE_LIMIT {
                    let mut recent = String::new();
                    if (&disk.file)
                        .take(FILE_LIMIT)
                        .read_to_string(&mut recent)
                        .is_ok()
                    {
                        lines.extend(
                            recent
                                .lines()
                                .rev()
                                .take(RECORDS)
                                .map(Record::from_line)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev(),
                        );
                    }
                }
                Some(disk)
            }
            Err(error) => {
                let message = format!("WARN 日志文件不可用：{error}");
                eprintln!("AeroBox: {message}");
                lines.push_back(Record {
                    level: log::Level::Warn,
                    text: message,
                });
                None
            }
        };
        Self(Mutex::new(Buffer {
            lines,
            disk,
            level,
            revision: 1,
        }))
    }
    pub fn set_level(&self, level: log::LevelFilter) {
        let mut buffer = self.0.lock();
        if buffer.level != level {
            buffer.level = level;
            buffer.revision = buffer.revision.wrapping_add(1);
        }
    }
    pub fn revision(&self) -> u64 {
        self.0.lock().revision
    }
    pub fn push(&self, level: log::Level, text: &str) {
        {
            let buffer = self.0.lock();
            if level > buffer.level {
                return;
            }
        }
        let text = redact(text);
        let timestamp = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false);
        let line = format!("{timestamp} {level} {text}");
        let mut buffer = self.0.lock();
        if level > buffer.level {
            return;
        }
        if let Some(disk) = &mut buffer.disk
            && let Err(error) = disk.append(&line)
        {
            buffer.disk = None;
            let message = format!("{timestamp} WARN 日志保存失败：{error}");
            eprintln!("AeroBox: {message}");
            buffer.lines.push_back(Record {
                level: log::Level::Warn,
                text: message,
            });
        }
        buffer.lines.push_back(Record { level, text: line });
        while buffer.lines.len() > RECORDS {
            buffer.lines.pop_front();
        }
        buffer.revision = buffer.revision.wrapping_add(1);
    }
    pub fn text(&self) -> String {
        let buffer = self.0.lock();
        buffer
            .lines
            .iter()
            .filter(|record| record.level <= buffer.level)
            .map(|record| record.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn clear(&self) {
        let mut buffer = self.0.lock();
        buffer.lines.clear();
        if let Some(disk) = &mut buffer.disk
            && let Err(error) = disk.clear()
        {
            buffer.lines.push_back(Record {
                level: log::Level::Warn,
                text: format!("WARN 清理日志文件失败：{error}"),
            });
        }
        buffer.revision = buffer.revision.wrapping_add(1);
    }
}

fn redact(text: &str) -> String {
    static URL: OnceLock<Regex> = OnceLock::new();
    static SECRET: OnceLock<Regex> = OnceLock::new();
    let url = URL.get_or_init(|| Regex::new(r#"(?i-u:\b(?:https?|socks(?:4a?|5h?)?|ss|ssr|vmess|vless|trojan|anytls|hy2?|hysteria2?|tuic|tsubasa|naive(?:\+(?:https|quic))?|quic|tls))://[^ \t\r\n<>"']+"#).unwrap());
    let secret = SECRET.get_or_init(|| Regex::new(r#"(["']?(?i-u:\b(?:password|passwd|token|secret|uuid|user_id|authorization|private[_-]?key|public[_-]?key|short[_-]?id|obfs[_-]?password|salamander|psk|api[_-]?key|cookie|auth|subscription[_-]?url))["']?[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^ \t\r\n,;]+)"#).unwrap());
    let text = url.replace_all(text, "[URL已隐藏]");
    let text = secret.replace_all(&text, "${1}[已隐藏]");
    let mut output = text.replace(['\r', '\n'], " ⏎ ");
    if output.len() > LINE_LIMIT {
        let end = output.floor_char_boundary(LINE_LIMIT);
        output.truncate(end);
        output.push_str(" …");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persistent_logs_redact_credentials_rotate_and_clear() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let logs = Logs::new(directory.path(), log::LevelFilter::Info);
        logs.push(log::Level::Warn, "request https://user:password@host/sub?token=hidden failed uuid=private-id password=secret-value\nsecond line");
        let path = directory.path().join("logs/AeroBox.log");
        let text = fs::read_to_string(&path).unwrap();
        for private in ["hidden", "private-id", "secret-value", "user:"] {
            assert!(!text.contains(private), "{text}");
        }
        assert_eq!(text.lines().count(), 1);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            Logs::new(directory.path(), log::LevelFilter::Info)
                .text()
                .contains("request")
        );
        for _ in 0..210 {
            logs.push(log::Level::Info, &"界".repeat(5000));
        }
        let files = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 3);
        for file in files {
            assert!(file.unwrap().metadata().unwrap().len() <= FILE_LIMIT);
        }
        logs.clear();
        assert!(logs.text().is_empty());
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
        assert_eq!(
            fs::read_dir(directory.path().join("logs")).unwrap().count(),
            1
        );
    }
    #[test]
    fn configured_level_filters_new_records_and_saved_history() {
        let directory = tempfile::tempdir().unwrap();
        let logs = Logs::new(directory.path(), log::LevelFilter::Info);
        logs.push(log::Level::Info, "old informational entry");
        logs.push(log::Level::Error, "first failure");
        drop(logs);
        let logs = Logs::new(directory.path(), log::LevelFilter::Error);
        logs.push(log::Level::Info, "listener started");
        logs.push(log::Level::Warn, "network changing");
        logs.push(log::Level::Error, "second failure");
        let text = logs.text();
        assert!(text.contains("first failure") && text.contains("second failure"));
        assert_eq!(text.lines().count(), 2, "{text}");
        let file = fs::read_to_string(directory.path().join("logs/AeroBox.log")).unwrap();
        assert!(!file.contains("listener started") && !file.contains("network changing"));
        logs.set_level(log::LevelFilter::Debug);
        logs.push(log::Level::Debug, "requested detail");
        assert!(logs.text().contains("requested detail"));
        logs.set_level(log::LevelFilter::Error);
        assert_eq!(logs.text().lines().count(), 2);
    }
    #[test]
    fn refuses_symbolic_log_targets() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("unrelated");
        fs::write(&target, "keep").unwrap();
        fs::create_dir(directory.path().join("logs")).unwrap();
        std::os::unix::fs::symlink(&target, directory.path().join("logs/AeroBox.log")).unwrap();
        let logs = Logs::new(directory.path(), log::LevelFilter::Info);
        logs.push(log::Level::Info, "message");
        assert_eq!(fs::read_to_string(target).unwrap(), "keep");
        assert!(logs.text().contains("message"));
    }
}

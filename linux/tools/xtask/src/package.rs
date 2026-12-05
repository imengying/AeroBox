use crate::{APP_ID, process, root, target};
use anyhow::{Result, ensure};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const NAME: &str = "AeroBoxForLinux-linux-amd64";

fn check_version(output: &str, version: &str) -> Result<()> {
    let line = output.strip_suffix('\n').unwrap_or(output);
    let revision = line
        .strip_prefix(&format!("AeroBox {version} ("))
        .and_then(|value| value.strip_suffix(") · Rust / GTK4 / Wayland"));
    ensure!(
        revision.is_some_and(|value| !value.is_empty()
            && !value
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '(' | ')'))),
        "Unexpected version (expected AeroBox {version} with a revision): {output}"
    );
    Ok(())
}

fn files() -> [String; 4] {
    [
        "AeroBox".into(),
        "install.sh".into(),
        "uninstall.sh".into(),
        format!("{APP_ID}.png"),
    ]
}

pub fn create() -> Result<PathBuf> {
    ensure!(
        std::env::consts::ARCH == "x86_64",
        "Release packaging requires x86_64"
    );
    let output = target().join("packages");
    fs::create_dir_all(&output)?;
    let path = output.join(format!("{NAME}.tar.gz"));
    let temporary = tempfile::NamedTempFile::new_in(&output)?;
    let mut archive =
        tar::Builder::new(GzEncoder::new(temporary.reopen()?, Compression::default()));
    for name in files() {
        let source = match name.as_str() {
            "AeroBox" => target().join("release/AeroBox"),
            "install.sh" | "uninstall.sh" => root().join("scripts").join(&name),
            _ => root().join("resources/icons").join(&name),
        };
        let mut file = File::open(&source)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(file.metadata()?.len());
        header.set_mode(if name.ends_with(".png") { 0o644 } else { 0o755 });
        header.set_cksum();
        archive.append_data(&mut header, Path::new(NAME).join(&name), &mut file)?;
    }
    archive.into_inner()?.finish()?.sync_all()?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temporary.persist(&path)?;
    Ok(path)
}

pub fn check(path: &Path) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(path)?));
    let mut expected: BTreeSet<_> = files()
        .map(|name| Path::new(NAME).join(name))
        .into_iter()
        .collect();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if entry.header().entry_type().is_dir() {
            ensure!(
                path == Path::new(NAME),
                "Unexpected archive directory: {}",
                path.display()
            );
            continue;
        }
        ensure!(
            entry.header().entry_type().is_file() && expected.remove(&path),
            "Unexpected or duplicate archive entry: {}",
            path.display()
        );
        ensure!(entry.unpack_in(directory.path())?, "Invalid archive path");
    }
    ensure!(expected.is_empty(), "Missing archive files: {expected:?}");
    let manifest: toml::Value = toml::from_str(&fs::read_to_string(root().join("Cargo.toml"))?)?;
    let version = std::env::var("AEROBOX_VERSION")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            manifest["workspace"]["package"]["version"]
                .as_str()
                .unwrap()
                .to_owned()
        });
    let package = directory.path().join(NAME);
    let binary = package.join("AeroBox");
    ensure!(
        fs::metadata(&binary)?.permissions().mode() & 0o111 != 0,
        "Binary is not executable"
    );
    let output = process::output(Command::new(&binary).arg("--version"))?;
    check_version(&output, &version)?;
    let (status, _, stderr) = process::capture(
        Command::new(&binary)
            .arg("--smoke-test")
            .arg(directory.path().join("unused.png")),
        Duration::from_secs(10),
    )?;
    ensure!(
        !status.success() && stderr.contains("未知参数 --smoke-test"),
        "Release includes UI test entry point"
    );

    let prefix = directory.path().join("install with spaces");
    let config = directory.path().join("config");
    let script = |name| {
        let mut command = Command::new(package.join(name));
        command
            .env("PREFIX", &prefix)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", prefix.join("share"))
            .env("XDG_CACHE_HOME", directory.path().join("cache"));
        command
    };
    process::output(&mut script("install.sh"))?;
    let installed = prefix.join("bin/AeroBox");
    let desktop = prefix.join(format!("share/applications/{APP_ID}.desktop"));
    let icon = prefix.join(format!("share/icons/hicolor/512x512/apps/{APP_ID}.png"));
    ensure!(
        fs::read(&installed)? == fs::read(&binary)?,
        "Installer changed executable"
    );
    let launcher = fs::read_to_string(&desktop)?;
    ensure!(
        launcher.contains(&format!("Exec=\"{}\"", installed.display()))
            && launcher.contains(&format!("StartupWMClass={APP_ID}"))
            && launcher.contains("OnlyShowIn=GNOME;"),
        "Incorrect desktop launcher"
    );
    ensure!(
        fs::read(&icon)? == fs::read(package.join(format!("{APP_ID}.png")))?,
        "Incorrect installed icon"
    );
    let state = config.join("AeroBoxForLinux/state.json");
    fs::create_dir_all(state.parent().unwrap())?;
    fs::write(&state, "preserve user data\n")?;
    process::output(&mut script("uninstall.sh"))?;
    ensure!(
        [installed, desktop, icon].iter().all(|path| !path.exists()),
        "Uninstall left application files"
    );
    ensure!(
        fs::read_to_string(state)? == "preserve user data\n",
        "Uninstall removed user data"
    );
    println!("Release {version}: archive, production executable, install and uninstall passed");
    Ok(())
}

#[cfg(test)]
#[path = "../../../src/version.rs"]
mod version;

#[cfg(test)]
mod tests {
    use super::{check_version, version::display};

    #[test]
    fn package_accepts_the_production_cli_version_format() {
        for (version, revision) in [
            ("0.1.0", "9ac4aee"),
            ("0.1.0", "v0.1.0"),
            ("2.2.1", "9ac4aee"),
            ("2.2.1", "9ac4aee-dirty"),
            ("2.2.1", "source-archive"),
            ("9.8.7", "v9.8.7"),
            ("9.8.7-beta.1+build.7", "v9.8.7-beta.1+build.7-2-g9ac4aee"),
        ] {
            let output = format!("{}\n", display(version, revision));
            check_version(&output, version).unwrap();
        }
    }

    #[test]
    fn package_rejects_mismatched_versions_and_malformed_output() {
        for version in ["2.2.10", "2.2.1-beta", "2.2.1+build.7", "9.8.7"] {
            assert!(check_version(&display(version, "9ac4aee"), "2.2.1").is_err());
        }
        for output in [
            "AeroBox 2.2.1 · Rust / GTK4 / Wayland",
            "AeroBox 2.2.1 () · Rust / GTK4 / Wayland",
            "AeroBox 2.2.1 ( ) · Rust / GTK4 / Wayland",
            "AeroBox 2.2.1 (9ac4aee · Rust / GTK4 / Wayland",
            "AeroBox 2.2.1 (9ac4aee) · other runtime",
            "AeroBox 2.2.1 (9ac4aee) · Rust / GTK4 / Wayland\nextra output\n",
            "AeroBox 2.2.1 (9ac4aee) · Rust / GTK4 / Wayland\n\n",
        ] {
            assert!(
                check_version(output, "2.2.1").is_err(),
                "accepted {output:?}"
            );
        }
    }
}

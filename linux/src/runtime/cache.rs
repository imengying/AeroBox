//! Reclaim generated rules only after a successful application transaction.
use super::*;
use crate::net::{
    network::rule_set::{CACHE_LOCK_SUFFIX, CACHE_STAGE_SUFFIX},
    network::rule_updater::{self, CacheLease},
};
use std::{collections::HashSet, path::PathBuf};

pub(crate) fn collect_rules(
    state: &State,
    dir: &Path,
    lease: &CacheLease,
    active: Vec<PathBuf>,
) -> Result<()> {
    lease.check()?;
    let mut retained: HashSet<_> = active.into_iter().collect();
    for rule in &state.rulesets {
        if !rule.is_remote() && !rule.source.is_empty() {
            retained.insert(std::path::absolute(&rule.source)?);
        }
        retained.insert(dir.join("rules").join(format!(
            "{}.{}",
            rule.id,
            if rule.binary { "srs" } else { "json" }
        )));
        retained.insert(if rule.is_remote() {
            remote_rule_path(rule, dir)
        } else {
            local_rule_path(rule, dir, &rule_data(rule, dir)?)
        });
    }
    for (directory, hashed, remote) in [
        (dir.join("rules/runtime"), true, false),
        (dir.join("rules/cache"), true, true),
        (dir.join("rules"), false, false),
    ] {
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        ensure!(metadata.file_type().is_dir(), "规则目录被替换，停止清理");
        let mut obsolete = HashSet::new();
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let name = name
                .strip_suffix(CACHE_LOCK_SUFFIX)
                .or_else(|| name.strip_suffix(CACHE_STAGE_SUFFIX))
                .unwrap_or(name);
            if generated(name, hashed) && !retained.contains(&directory.join(name)) {
                obsolete.insert(directory.join(name));
            }
        }
        for path in obsolete {
            lease.check()?;
            rule_updater::remove_unused(&path, remote.then_some(lease))?;
        }
    }
    Ok(())
}

fn generated(name: &str, hashed: bool) -> bool {
    let Some(stem) = name
        .strip_suffix(".json")
        .or_else(|| name.strip_suffix(".srs"))
    else {
        return false;
    };
    let id = if hashed {
        let Some((id, digest)) = stem.rsplit_once('-') else {
            return false;
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return false;
        }
        id
    } else {
        stem
    };
    uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn collection_retains_current_disabled_active_and_unknown_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let cache = dir.join("rules/cache");
        rule_updater::create_cache_directory(&cache).unwrap();
        let lease = rule_updater::cache_lease(&cache).unwrap();
        let mut state = State::default();
        let mut rule = model::RuleSet {
            enabled: false,
            ..Default::default()
        };
        let old = rule_file(&rule, dir).unwrap();
        rule.content = json!({"version":3,"rules":[{"domain":["new.example"]}]});
        let current = rule_file(&rule, dir).unwrap();
        state.rulesets = vec![rule];
        let unknown = old.parent().unwrap().join("user.json");
        fs::write(&unknown, b"user data").unwrap();
        let link = old
            .parent()
            .unwrap()
            .join(format!("{}-{}.json", model::id(), "a".repeat(64)));
        symlink(&unknown, &link).unwrap();
        collect_rules(&state, dir, &lease, vec![old.clone()]).unwrap();
        assert!(old.exists());
        state.rulesets[0].source = old.to_str().unwrap().into();
        collect_rules(&state, dir, &lease, vec![]).unwrap();
        assert!(
            old.exists(),
            "a configured import source must never be collected"
        );
        state.rulesets[0].source.clear();
        collect_rules(&state, dir, &lease, vec![]).unwrap();
        assert!(!old.exists());
        assert!(current.exists());
        assert!(unknown.exists());
        assert!(link.is_symlink());
        assert!(cache.join("owner.lock").exists());
    }

    #[test]
    fn collection_skips_an_install_in_progress_and_cleans_its_sidecars_later() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("rules/cache");
        rule_updater::create_cache_directory(&cache).unwrap();
        let lease = rule_updater::cache_lease(&cache).unwrap();
        let rule = model::RuleSet {
            source: "https://example.test/rules".into(),
            ..Default::default()
        };
        let path = remote_rule_path(&rule, temp.path());
        let lock_path = path.with_file_name(format!(
            "{}{}",
            path.file_name().unwrap().to_str().unwrap(),
            CACHE_LOCK_SUFFIX
        ));
        model::atomic_write(&path, b"rules", 0o600).unwrap();
        model::atomic_write(&lock_path, b"", 0o600).unwrap();
        let lock = fs::File::open(&lock_path).unwrap();
        lock.try_lock().unwrap();
        let mut state = State::default();
        state.rulesets.clear();
        collect_rules(&state, temp.path(), &lease, vec![]).unwrap();
        assert!(path.exists());
        drop(lock);
        collect_rules(&state, temp.path(), &lease, vec![]).unwrap();
        assert!(!path.exists());
        assert!(!lock_path.exists());
    }
}

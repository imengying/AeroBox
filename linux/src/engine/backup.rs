//! Portable snapshots and rollback of newly installed rule files.
use super::Service;
use crate::{model::State, runtime};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    fs,
    mem::DropGuard,
    path::{Path, PathBuf},
};

impl Service {
    pub fn export_backup(&self, path: &Path) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let mut state = self.snapshot();
        for rule in &mut state.rulesets {
            if !rule.binary && rule.is_remote() {
                rule.content = serde_json::from_slice(&self.rule_bytes(rule)?)?;
            }
        }
        crate::backup::export(path, &state, |rule| self.rule_bytes(rule).ok())
    }

    pub fn restore_backup(&self, path: &Path) -> Result<(usize, usize)> {
        let (imported, files) = crate::backup::read(path)?;
        let _op = self.operation.lock().unwrap();
        self.restore_backup_locked(imported, files)
    }

    fn restore_backup_locked(
        &self,
        imported: State,
        files: HashMap<String, Vec<u8>>,
    ) -> Result<(usize, usize)> {
        let before = self.snapshot();
        let (candidate, files) = crate::backup::merge(&before, imported, files)?;
        // Only new IDs are written during a merge; rollback can safely remove
        // these files without touching an existing resource's cached bytes.
        let store = self.store.lock().unwrap();
        let mut installed = DropGuard::new(Vec::<PathBuf>::new(), |paths| {
            for path in paths {
                let _ = fs::remove_file(path);
            }
        });
        for rule in &candidate.rulesets {
            if let Some(bytes) = files.get(&rule.id) {
                let path = store.rule_path(rule);
                ensure!(!path.exists(), "规则集缓存已存在：{}", rule.name);
                crate::model::atomic_write(&path, bytes, 0o600)
                    .with_context(|| format!("无法写入规则集「{}」", rule.name))?;
                installed.push(path);
            } else if rule.is_remote()
                && !rule.binary
                && !before.rulesets.iter().any(|current| current.id == rule.id)
            {
                // The backup contains a validated snapshot, including empty
                // JSON rules. Install it explicitly so updated=0 cannot turn
                // a restored empty snapshot into a first-download placeholder.
                let path = runtime::remote_rule_path(rule, &store.dir);
                ensure!(!path.exists(), "规则集缓存已存在：{}", rule.name);
                crate::model::atomic_write(&path, &serde_json::to_vec(&rule.content)?, 0o600)?;
                installed.push(path);
            }
        }
        drop(store);
        self.commit_state(&before, candidate)?;
        DropGuard::dismiss(installed);
        let counts = (
            self.snapshot().subscriptions.len() - before.subscriptions.len(),
            self.snapshot().rulesets.len() - before.rulesets.len(),
        );
        self.log("备份已合并恢复");
        Ok(counts)
    }
}

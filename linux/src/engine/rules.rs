//! Rule editing, downloads, and cache lifetime.
use super::{Prepared, Service, read_bounded_local_file};
use crate::{
    model::{self, RuleSet, State, atomic_write, now, pretty},
    network, runtime,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

impl Service {
    pub fn apply_ruleset_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        candidate
            .rulesets
            .iter_mut()
            .find(|r| r.id == id)
            .context("规则集不存在")?
            .enabled = enabled;
        self.commit_state(&before, candidate)
    }

    /// A creation expects an unused ID. An edit must still match the snapshot
    /// from when the editor opened, including any manual refresh.
    pub fn save_ruleset(&self, original: Option<&RuleSet>, mut rule: RuleSet) -> Result<()> {
        rule.source = rule.source.trim().to_owned();
        // Editing a delivery address or format must validate that source now.
        // Seeding its new cache with the previous source's bytes would report
        // success while continuing to apply old rules until the next update.
        let mut downloaded = if !rule.source.is_empty()
            && original.map_or(!rule.is_remote(), |r| {
                r.source != rule.source || r.binary != rule.binary
            }) {
            Some(self.download_rule(&mut rule)?)
        } else {
            None
        };
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        ensure!(
            before.rulesets.iter().find(|r| r.id == rule.id) == original,
            "规则集已更改或删除，请重新打开编辑器"
        );
        if rule.binary && rule.source.is_empty() {
            // Restored SRS snapshots can be self-contained. Clearing an online
            // source must preserve its latest bytes before cache collection.
            let saved = original
                .filter(|r| r.binary)
                .context("请填写 SRS 规则链接或本地文件路径")?;
            let bytes = self
                .rule_bytes(saved)
                .context("缺少 SRS 数据，请填写规则来源")?;
            crate::net::network::rule_set::validate_bytes(&bytes, true)?;
            if !saved.source.is_empty() {
                downloaded = Some(bytes);
            }
        }
        let mut candidate = (*before).clone();
        if let Some(existing) = candidate.rulesets.iter_mut().find(|r| r.id == rule.id) {
            if downloaded.is_some() || existing.content != rule.content {
                rule.updated = now().max(existing.updated.saturating_add(1));
            }
            *existing = rule.clone();
        } else {
            candidate.rulesets.push(rule.clone());
        }
        if let Some(bytes) = downloaded {
            self.commit_rule_download(&before, candidate, &rule, &bytes)
        } else {
            self.commit_state(&before, candidate)
        }
    }

    pub fn update_ruleset(&self, id: &str) -> Result<()> {
        let mut r = self
            .snapshot()
            .rulesets
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .context("规则集不存在")?;
        let original_content = r.content.clone();
        let bytes = self.download_rule(&mut r)?;
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let current = before
            .rulesets
            .iter()
            .find(|rule| rule.id == id)
            .context("规则集已被删除")?;
        ensure!(
            current.source == r.source
                && current.binary == r.binary
                && current.content == original_content
                && current.updated == r.updated,
            "规则集更新期间被编辑，请重试"
        );
        let mut candidate = (*before).clone();
        let target = candidate
            .rulesets
            .iter_mut()
            .find(|rule| rule.id == id)
            .context("规则集已被删除")?;
        target.content.clone_from(&r.content);
        // Each manual download owns a distinct immutable runtime cache, even
        // when two updates finish within the same clock second.
        target.updated = now().max(current.updated.saturating_add(1));
        let target = target.clone();
        self.commit_rule_download(&before, candidate, &target, &bytes)?;
        self.log(format!("规则集「{}」更新完成", r.name));
        Ok(())
    }

    fn download_rule(&self, rule: &mut RuleSet) -> Result<Vec<u8>> {
        ensure!(!rule.source.is_empty(), "请填写规则集来源");
        let bytes = if rule.is_remote() {
            self.download(&rule.source, concat!("AeroBox/", env!("AEROBOX_VERSION")))?
                .0
        } else {
            read_bounded_local_file(Path::new(&rule.source), 32 * 1024 * 1024)
                .context("无法读取规则文件")?
        };
        crate::net::network::rule_set::validate_bytes(&bytes, rule.binary)?;
        if !rule.binary {
            rule.content = serde_json::from_slice(&bytes)?;
            ensure!(rule.content["rules"].is_array(), "规则集缺少 rules 数组");
        }
        Ok(bytes)
    }

    fn commit_rule_download(
        &self,
        before: &State,
        candidate: State,
        rule: &RuleSet,
        bytes: &[u8],
    ) -> Result<()> {
        candidate.validate()?;
        let mut paths = vec![self.rule_path(rule)];
        if rule.is_remote() {
            paths.push(runtime::remote_rule_path(rule, &self.dir()));
        }
        let mut replaced = Vec::new();
        let result = (|| -> Result<()> {
            for path in paths {
                let previous = match fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                atomic_write(&path, bytes, 0o600)?;
                replaced.push((path, previous));
            }
            self.commit_state(before, candidate)
        })();
        if let Err(error) = result {
            let mut errors = Vec::new();
            for (path, previous) in replaced.into_iter().rev() {
                let restore = if let Some(bytes) = previous {
                    atomic_write(&path, &bytes, 0o600)
                } else {
                    fs::remove_file(&path).map_err(Into::into)
                };
                if let Err(restore) = restore {
                    errors.push(format!("{restore:#}"));
                }
            }
            if !errors.is_empty() {
                return Err(error.context(format!("恢复规则文件失败：{}", errors.join("; "))));
            }
            return Err(error);
        }
        Ok(())
    }
    fn rule_path(&self, r: &RuleSet) -> PathBuf {
        self.store.lock().unwrap().rule_path(r)
    }
    pub(super) fn rule_bytes(&self, rule: &RuleSet) -> Result<Vec<u8>> {
        if rule.is_remote() {
            let cached = runtime::remote_rule_path(rule, &self.dir());
            if cached.exists() {
                return Ok(fs::read(cached)?);
            }
        }
        if !rule.binary {
            return Ok(serde_json::to_vec(&rule.content)?);
        }
        Ok(fs::read(self.rule_path(rule)).or_else(|_| {
            model::builtin_seed(&rule.id)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        })?)
    }
    pub fn rule_source(&self, id: &str) -> Result<String> {
        let state = self.snapshot();
        let rule = state
            .rulesets
            .iter()
            .find(|r| r.id == id)
            .context("规则集不存在")?;
        let bytes = self.rule_bytes(rule)?;
        if !rule.binary {
            return Ok(pretty(&serde_json::from_slice::<Value>(&bytes)?));
        }
        Ok(pretty(&crate::net::network::rule_set::decompile_srs(
            &bytes,
        )?))
    }
    pub fn save_rule_source(&self, original: &RuleSet, text: &str) -> Result<()> {
        crate::net::network::rule_set::validate_bytes(text.as_bytes(), false)?;
        let mut rule = original.clone();
        rule.binary = false;
        rule.source.clear();
        rule.content = serde_json::from_str(text)?;
        self.save_ruleset(Some(original), rule)
    }

    pub(super) async fn fetch_missing_rules(
        &self,
        prepared: &Prepared,
        cancelled: &crate::net::runtime::session::CancellationToken,
    ) -> Result<()> {
        network::ensure_tls_provider();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("AeroBox/", env!("AEROBOX_VERSION")));
        if let Some(port) = self.download_proxy_port() {
            builder = builder.proxy(network::local_proxy(port)?);
        }
        let client = builder.build()?;
        for source in prepared
            .config
            .iter()
            .filter_map(|entry| match entry {
                crate::net::config::Config::RuleSourceGroup(group) => Some(&group.rules),
                _ => None,
            })
            .flatten()
            .filter_map(|entry| match entry {
                crate::net::network::rules::Expression::Source(source) if source.url.is_some() => {
                    Some(source)
                }
                _ => None,
            })
        {
            let path = &source.path;
            if path.exists() {
                continue;
            }
            let binary = source.format == Some(crate::net::network::rule_set::Format::Srs);
            let request = async {
                let mut response = client
                    .get(source.url.as_deref().unwrap())
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| {
                        anyhow::anyhow!("规则下载失败：{}", network::request_failure(&e))
                    })?;
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|e| {
                    anyhow::anyhow!("规则下载失败：{}", network::request_failure(&e))
                })? {
                    ensure!(
                        bytes.len() + chunk.len() <= 32 * 1024 * 1024,
                        "规则文件超过32 MiB"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                crate::net::network::rule_set::validate_bytes(&bytes, binary)?;
                atomic_write(path, &bytes, 0o600)
            };
            tokio::select! {
                biased;
                _=cancelled.cancelled()=>bail!("启动已取消"),
                result=request=>result?,
            }
        }
        Ok(())
    }

    /// Called with the application operation lock, after rollback is no longer
    /// needed. A live session contributes its active and pending dependencies.
    pub(super) fn collect_rules(&self) {
        let result = (|| -> Result<()> {
            let dir = self.dir();
            if !dir.join("rules").exists() {
                return Ok(());
            }
            let session = self.running.lock().unwrap().session.clone();
            let (lease, paths) = if let Some(session) = session {
                let state = runtime::executor().block_on(session.rule_cache_state())?;
                (state.lease.context("网络运行未持有规则缓存")?, state.paths)
            } else {
                let cache = dir.join("rules/cache");
                crate::net::network::rule_updater::create_cache_directory(&cache)?;
                (
                    Arc::new(crate::net::network::rule_updater::cache_lease(&cache)?),
                    vec![],
                )
            };
            runtime::collect_rules(&self.snapshot(), &dir, &lease, paths)
        })();
        if let Err(error) = result {
            self.log_error(format!("暂未清理闲置规则文件：{error:#}"));
        }
    }
}

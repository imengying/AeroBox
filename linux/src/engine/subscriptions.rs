//! Subscription editing, selection and refresh.
use super::{NodeSelection, Service, SubscriptionNode, model, read_bounded_local_file};
use crate::{model::now, subscription};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

impl Service {
    pub fn subscription_nodes(&self, id: &str) -> Result<Vec<SubscriptionNode>> {
        let state = self.snapshot();
        let sub = state
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .context("订阅不存在")?;
        let run = self.running.lock().unwrap();
        let prepared = run
            .prepared
            .as_ref()
            .filter(|_| run.session.as_ref().is_some_and(|c| c.is_running()));
        Ok(model::selectable_nodes(&sub.nodes)
            .map(|source| {
                let tag = source["tag"].as_str().unwrap_or_default();
                let key = NodeSelection {
                    subscription_id: id.into(),
                    node_tag: tag.into(),
                };
                let available = prepared
                    .is_some_and(|p| p.nodes.get(&key).is_some_and(|n| n.source == *source));
                let selected = prepared.map_or(
                    state.settings.active_subscription == id
                        && sub.selected_node.as_deref() == Some(tag),
                    |p| available && p.selected_node.as_ref() == Some(&key),
                );
                SubscriptionNode {
                    subscription_id: id.into(),
                    node_tag: tag.into(),
                    protocol: source["type"].as_str().unwrap_or_default().into(),
                    selected,
                    delay_ms: run.delays.get(&key).copied(),
                }
            })
            .collect())
    }
    pub fn select_subscription(&self, id: &str) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        ensure!(
            candidate
                .subscriptions
                .iter()
                .any(|s| s.id == id && model::has_selectable_node(&s.nodes)),
            "此订阅没有可连接节点"
        );
        candidate.settings.active_subscription = id.into();
        self.commit_state(&before, candidate)
    }
    pub fn select_subscription_node(&self, id: &str, tag: &str) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        let sub = candidate
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id)
            .context("订阅不存在")?;
        ensure!(
            model::selectable_nodes(&sub.nodes).any(|n| n["tag"] == tag),
            "节点不存在"
        );
        sub.selected_node = Some(tag.into());
        candidate.settings.active_subscription = id.into();
        self.commit_state(&before, candidate)
    }

    pub fn update_subscription(&self, id: &str) -> Result<()> {
        ensure!(self.begin_subscription_update(id, false)?, "订阅正在更新");
        self.finish_subscription_update(id)
    }

    pub fn save_subscription(
        &self,
        original: &model::Subscription,
        next: model::Subscription,
    ) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let index = before
            .subscriptions
            .iter()
            .position(|sub| sub.id == original.id)
            .context("订阅已被删除，请重新打开编辑器")?;
        let current = &before.subscriptions[index];
        // Downloaded nodes and quota are live data, not form fields. Preserve
        // them while still rejecting a source/settings edit from an old form.
        ensure!(
            current.name == original.name
                && current.source == original.source
                && current.auto_update == original.auto_update
                && current.update_interval_minutes == original.update_interval_minutes,
            "订阅在编辑期间已被修改，请重新打开编辑器"
        );
        let mut candidate = (*before).clone();
        let target = &mut candidate.subscriptions[index];
        if next.source != current.source {
            target.updated = 0;
        }
        target.name = next.name;
        target.source = next.source;
        target.auto_update = next.auto_update;
        target.update_interval_minutes = next.update_interval_minutes;
        self.commit_state(&before, candidate)
    }

    pub fn save_subscription_nodes(
        &self,
        original: &model::Subscription,
        nodes: Vec<Value>,
    ) -> Result<()> {
        model::validate_nodes(&nodes)?;
        ensure!(model::has_selectable_node(&nodes), "订阅没有可连接节点");
        self.apply_subscription_update(original, |target| {
            target.nodes = nodes;
            target.import_issues.clear();
        })
    }

    pub fn import_subscription(&self, mut sub: model::Subscription) -> Result<()> {
        if !sub.source.trim().is_empty() {
            ensure!(
                !self
                    .snapshot()
                    .subscriptions
                    .iter()
                    .any(|existing| existing.source == sub.source),
                "此订阅已导入"
            );
            self.fetch_subscription(&mut sub, true)?;
        } else {
            ensure!(!sub.nodes.is_empty(), "订阅没有节点");
            model::validate_nodes(&sub.nodes)?;
        }
        sub.updated = now();
        ensure!(model::has_selectable_node(&sub.nodes), "订阅没有可连接节点");
        let name = sub.name.clone();
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        ensure!(
            sub.source.is_empty() || !before.subscriptions.iter().any(|s| s.source == sub.source),
            "此订阅已导入"
        );
        let mut candidate = (*before).clone();
        candidate.subscriptions.push(sub);
        self.commit_state(&before, candidate)?;
        self.log(format!("订阅「{name}」已导入"));
        Ok(())
    }

    pub fn update_due_subscriptions(&self) -> Result<usize> {
        let mut updated = 0;
        for subscription in &self.snapshot().subscriptions {
            if due(subscription)
                && self.begin_subscription_update(&subscription.id, true)?
                && self.finish_subscription_update(&subscription.id).is_ok()
            {
                updated += 1;
            }
        }
        Ok(updated)
    }

    fn begin_subscription_update(&self, id: &str, only_due: bool) -> Result<bool> {
        let mut attempts = self.subscriptions.lock().unwrap();
        let state = self.snapshot();
        let subscription = state
            .subscriptions
            .iter()
            .find(|sub| sub.id == id)
            .context("订阅不存在")?;
        // The schedule may have changed while an earlier download was in flight.
        if only_due && !due(subscription) {
            return Ok(false);
        }
        let attempt = attempts.entry(id.into()).or_default();
        if attempt.pending {
            return Ok(false);
        }
        if only_due
            && attempt
                .failed_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(300))
        {
            return Ok(false);
        }
        attempt.pending = true;
        Ok(true)
    }

    fn finish_subscription_update(&self, id: &str) -> Result<()> {
        let result = self.update_subscription_inner(id);
        let mut attempts = self.subscriptions.lock().unwrap();
        let attempt = attempts.entry(id.into()).or_default();
        attempt.pending = false;
        attempt.failed_at = result.as_ref().err().map(|_| Instant::now());
        drop(attempts);
        if let Err(error) = &result {
            let state = self.snapshot();
            let name = state
                .subscriptions
                .iter()
                .find(|sub| sub.id == id)
                .map_or(id, |sub| sub.name.as_str());
            self.log_error(format!("订阅「{name}」更新失败：{error:#}"));
        }
        result
    }

    fn update_subscription_inner(&self, id: &str) -> Result<()> {
        let state = self.snapshot();
        let original = state
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .context("订阅不存在")?;
        let mut sub = model::Subscription {
            name: original.name.clone(),
            source: original.source.clone(),
            ..Default::default()
        };
        self.fetch_subscription(&mut sub, false)?;
        self.apply_subscription_update(original, |target| {
            target.nodes = sub.nodes;
            target.import_issues = sub.import_issues;
            target.upload = sub.upload;
            target.download = sub.download;
            target.total = sub.total;
            target.expires = sub.expires;
        })
    }

    fn fetch_subscription(&self, sub: &mut model::Subscription, importing: bool) -> Result<()> {
        ensure!(!sub.source.trim().is_empty(), "请填写订阅来源");
        (sub.upload, sub.download, sub.total, sub.expires) = (0, 0, 0, 0);
        let online = model::is_online_source(&sub.source);
        let (bytes, header_pairs) = if online {
            let (bytes, headers) = self.download(&sub.source, subscription::USER_AGENT)?;
            let pairs: Vec<(String, String)> = headers
                .iter()
                .filter_map(|(name, value)| {
                    value
                        .to_str()
                        .ok()
                        .map(|v| (name.as_str().to_owned(), v.to_owned()))
                })
                .collect();
            (bytes, pairs)
        } else {
            (
                read_bounded_local_file(Path::new(&sub.source), 32 * 1024 * 1024)
                    .context("无法读取订阅文件")?,
                Vec::new(),
            )
        };
        let text = std::str::from_utf8(&bytes)?;
        let meta = aerobox_subscription::metadata::parse_metadata(
            text,
            online.then_some(sub.source.as_str()),
            &header_pairs,
        );
        if online {
            if importing {
                if sub.name == "新订阅"
                    && let Some(title) = meta.explicit_title.as_deref()
                    && !title.starts_with("base64:")
                {
                    sub.name = title.to_owned();
                }
                if sub.update_interval_minutes == model::UPDATE_INTERVAL_DEFAULT_MINUTES
                    && let Some(hours) = meta
                        .update_interval_hours
                        .filter(|hours| (1..=168).contains(hours))
                {
                    sub.update_interval_minutes = (hours as u32) * 60;
                }
            }
            if let Some(info) = meta.user_info {
                sub.upload = info.upload_bytes.unwrap_or(0);
                sub.download = info.download_bytes.unwrap_or(0);
                sub.total = info.total_bytes.unwrap_or(0);
                sub.expires = info.expire_timestamp_secs.unwrap_or(0);
            }
        }
        let (mut nodes, skipped) = subscription::parse_with_skips(&meta.sanitized_content)?;
        if online {
            for node in &mut nodes {
                aerobox_subscription::strip_untrusted_local_paths(node);
            }
        }
        let filtered = aerobox_subscription::info::filter_informational_nodes(
            nodes,
            (now() as i64).saturating_mul(1000),
            0,
        );
        if sub.total == 0
            && let Some(bytes) = filtered.traffic_bytes
        {
            sub.total = bytes;
        }
        if sub.expires == 0
            && let Some(millis) = filtered.expire_timestamp_millis.filter(|&ms| ms > 0)
        {
            sub.expires = (millis / 1000) as u64;
        }
        if !skipped.is_empty() {
            self.log(format!(
                "订阅「{}」{}",
                sub.name,
                subscription::skipped_summary(&skipped)
            ));
        }
        sub.nodes = filtered.nodes;
        sub.import_issues = skipped;
        model::validate_nodes(&sub.nodes)
    }

    fn apply_subscription_update(
        &self,
        original: &model::Subscription,
        edit: impl FnOnce(&mut model::Subscription),
    ) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let index = before
            .subscriptions
            .iter()
            .position(|sub| sub.id == original.id)
            .context("订阅已被删除")?;
        let current = &before.subscriptions[index];
        ensure!(
            current.source == original.source
                && current.updated == original.updated
                && current.nodes == original.nodes,
            "订阅在更新期间已被编辑，请重试"
        );
        let mut candidate = (*before).clone();
        let target = &mut candidate.subscriptions[index];
        edit(target);
        target.updated = now();
        self.commit_state(&before, candidate)?;
        self.log(format!("订阅「{}」更新完成", current.name));
        Ok(())
    }
    pub fn update_all_subscriptions(&self) -> Result<usize> {
        let mut updated = 0;
        let mut errors = Vec::new();
        for subscription in &self.snapshot().subscriptions {
            if subscription.source.trim().is_empty() {
                continue;
            }
            match self.update_subscription(&subscription.id) {
                Ok(()) => updated += 1,
                Err(error) => errors.push(format!("{}：{error:#}", subscription.name)),
            }
        }
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok(updated)
    }
}

fn due(subscription: &model::Subscription) -> bool {
    subscription.auto_update
        && !subscription.source.trim().is_empty()
        && now().saturating_sub(subscription.updated)
            >= u64::from(subscription.update_interval_minutes) * 60
}

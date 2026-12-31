//! Transactional state commit, live reload/restart, rollback, and resource deletion
//! for [`Service`].

use std::mem::DropGuard;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result, ensure};

use crate::{
    model::{self, State},
    runtime::{self, Prepared, Session},
};

use super::Service;

impl Service {
    /// Save an applied change only if its source state still matches.
    fn persist_if_current(&self, before: &State, candidate: State) -> Result<()> {
        self.write_store(|store| {
            ensure!(
                std::ptr::eq(store.state.as_ref(), before),
                "数据在操作期间已改变，请重试"
            );
            store.persist_validated(candidate)
        })
    }

    /// Runtime changes and persistence form one transaction. Rollback restores
    /// both the effective route and the desktop proxy on any failed save.
    pub(super) fn commit_state(&self, before: &State, mut candidate: State) -> Result<()> {
        candidate.normalize_selection();
        candidate.validate()?;
        let rules_changed = before.rulesets != candidate.rulesets;
        let old = self
            .status()
            .running
            .then(|| self.running_config())
            .transpose()?;
        let old_proxy = self.status().proxy;
        let new_proxy = if before.settings.system_proxy == candidate.settings.system_proxy {
            old_proxy
        } else {
            candidate.settings.system_proxy
        };
        let next = if old.is_some() && !candidate.settings.active_subscription.is_empty() {
            Some(
                match old
                    .as_ref()
                    .and_then(|previous| previous.with_selection(&candidate))
                {
                    Some(selected) => selected,
                    None => self.prepare_current(&candidate)?,
                },
            )
        } else {
            None
        };
        let mut changed = false;
        let apply = (|| -> Result<()> {
            if let Some(previous) = &old {
                if let Some(next) = &next {
                    self.ensure_tun_available(&next.settings)?;
                    if !next.same_config(previous)
                        || next.settings.dns_cache != previous.settings.dns_cache
                    {
                        let cancelled = crate::net::runtime::session::CancellationToken::new();
                        *self.starting.lock().unwrap() = Some(cancelled.clone());
                        let _clear = DropGuard::new((), |()| {
                            self.starting.lock().unwrap().take();
                        });
                        if !self.desired_running.load(Ordering::SeqCst) {
                            cancelled.cancel();
                        }
                        if !previous.same_transports(next) {
                            runtime::executor()
                                .block_on(self.fetch_missing_rules(next, &cancelled))?;
                        }
                        ensure!(self.desired_running.load(Ordering::SeqCst), "操作已取消");
                        // Reload validates and compiles once inside the session.
                        // A topology restart needs preflight before stopping the
                        // old listeners; a selector update needs neither.
                        if previous.requires_restart(next) {
                            runtime::executor().block_on(Session::check(next.config.clone()))?;
                        }
                        changed = true;
                        self.replace_running(next.clone())?;
                    } else {
                        runtime::configure(&next.settings, &self.logs);
                        self.running.lock().unwrap().prepared = Some(next.clone());
                    }
                    if changed || new_proxy != old_proxy {
                        self.set_proxy(new_proxy)?;
                    }
                } else {
                    changed = true;
                    self.stop_locked()?;
                }
            }
            self.persist_if_current(before, candidate)
        })();
        if let Err(error) = apply {
            if let Some(previous) = old {
                let restore = (|| -> Result<()> {
                    if changed {
                        if self.status().running {
                            self.replace_running(previous)?;
                        } else {
                            self.start_config_locked(previous, old_proxy)?;
                        }
                    } else {
                        runtime::configure(&previous.settings, &self.logs);
                        self.running.lock().unwrap().prepared = Some(previous);
                    }
                    self.set_proxy(old_proxy)
                })();
                if let Err(restore) = restore {
                    let _ = self.stop_locked();
                    return Err(error.context(format!("恢复原连接失败：{restore:#}")));
                }
            }
            return Err(error.context("未保存更改"));
        }
        if self.snapshot().settings.active_subscription.is_empty() {
            self.desired_running.store(false, Ordering::SeqCst);
        }
        self.subscription_revision.fetch_add(1, Ordering::SeqCst);
        if rules_changed {
            self.collect_rules();
        }
        self.changed();
        Ok(())
    }

    fn replace_running(&self, next: Prepared) -> Result<()> {
        let previous = self.running_config()?;
        if previous.requires_restart(&next) {
            let proxy = self.status().proxy;
            self.stop_locked()?;
            return self.start_config_locked(next, proxy);
        }
        let selected = next
            .selected_node
            .as_ref()
            .and_then(|key| next.nodes.get(key));
        let session = self.session()?;
        runtime::configure(&next.settings, &self.logs);
        let result = if previous.same_transports(&next)
            && previous.nodes == next.nodes
            && previous.settings.dns_cache == next.settings.dns_cache
        {
            runtime::executor().block_on(session.select(
                "proxy".into(),
                selected.context("缺少选中节点")?.tag.clone(),
            ))
        } else {
            runtime::executor().block_on(session.reload(next.config.clone()))
        };
        if let Err(error) = result {
            runtime::configure(&previous.settings, &self.logs);
            return Err(error.into());
        }
        runtime::executor().block_on(session.close_all())?;
        let mut run = self.running.lock().unwrap();
        run.prepared = Some(next);
        run.delays.clear();
        Ok(())
    }

    pub fn delete_resource(&self, kind: &str, id: &str) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        model::remove_resource(&mut candidate, kind, id)?;
        self.commit_state(&before, candidate)
    }
}

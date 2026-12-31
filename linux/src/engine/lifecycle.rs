use super::*;

impl Service {
    pub fn start(&self) -> Result<()> {
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        self.desired_running.store(true, Ordering::SeqCst);
        let _op = self.operation.lock().unwrap();
        if self.status().running {
            return Ok(());
        }
        let state = self.snapshot();
        let prepared = self.prepare_current(&state)?;
        self.start_config_locked(prepared, state.settings.system_proxy)?;
        self.collect_rules();
        Ok(())
    }
    pub(super) fn start_config_locked(&self, prepared: Prepared, proxy: bool) -> Result<()> {
        self.cancel_node_tests();
        ensure!(
            self.desired_running.load(Ordering::SeqCst) && !self.closing.load(Ordering::SeqCst),
            "启动已取消"
        );
        self.ensure_tun_available(&prepared.settings)?;
        crate::net::runtime::session::set_state_directory(self.network_state_dir())?;
        runtime::configure(&prepared.settings, &self.logs);
        let cancelled = crate::net::runtime::session::CancellationToken::new();
        *self.starting.lock().unwrap() = Some(cancelled.clone());
        if !self.desired_running.load(Ordering::SeqCst) {
            cancelled.cancel();
        }
        let started = runtime::executor().block_on(async {
            self.fetch_missing_rules(&prepared, &cancelled).await?;
            Ok::<_, anyhow::Error>(
                Session::start_cancellable(prepared.config.clone(), cancelled).await?,
            )
        });
        self.starting.lock().unwrap().take();
        let session = Arc::new(started.context("启动失败")?);
        if !self.desired_running.load(Ordering::SeqCst) || self.closing.load(Ordering::SeqCst) {
            runtime::executor().block_on(session.shutdown())?;
            bail!("启动已取消");
        }
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let stopped = session.stopped();
        let mut network_changes = session.subscribe_network_state();
        *self.running.lock().unwrap() = Running {
            session: Some(session),
            prepared: Some(prepared),
            started: Some(Instant::now()),
            generation: Some(generation),
            delays: HashMap::new(),
        };
        if let Err(error) = self.set_proxy(proxy) {
            let cleanup = self.stop_locked();
            return Err(error.context(format!("设置系统代理失败；清理结果：{cleanup:?}")));
        }
        let service = self.this.clone();
        let observer = service.clone();
        runtime::executor().spawn(async move {
            while network_changes.changed().await.is_ok() {
                let state = *network_changes.borrow_and_update();
                let Some(service) = observer.upgrade() else {
                    break;
                };
                if service.running.lock().unwrap().generation != Some(generation) {
                    break;
                }
                service.changed();
                if state == crate::net::runtime::session::NetworkState::Stopped {
                    break;
                }
            }
        });
        runtime::executor().spawn(async move {
            stopped.await;
            let _ = tokio::task::spawn_blocking(move || {
                let Some(service) = service.upgrade() else {
                    return;
                };
                let _op = service.operation.lock().unwrap();
                // A delayed exit from the old session must not stop its replacement.
                if service.running.lock().unwrap().generation != Some(generation) {
                    return;
                }
                if let Err(error) = service.stop_locked() {
                    service.log_error(format!("清理连接失败：{error:#}"));
                }
            })
            .await;
        });
        self.changed();
        Ok(())
    }
    pub fn stop(&self) -> Result<()> {
        self.desired_running.store(false, Ordering::SeqCst);
        self.cancel_node_tests();
        if let Some(cancelled) = self.starting.lock().unwrap().as_ref() {
            cancelled.cancel();
        }
        let _op = self.operation.lock().unwrap();
        self.stop_locked()?;
        self.collect_rules();
        Ok(())
    }
    pub(super) fn stop_locked(&self) -> Result<()> {
        self.cancel_node_tests();
        let restore = self.restore_proxy();
        let session = self.running.lock().unwrap().session.clone();
        let stopped = session.map_or(Ok(()), |session| {
            runtime::executor().block_on(session.shutdown())
        });
        *self.running.lock().unwrap() = Running::default();
        self.changed();
        stopped?;
        restore
    }
    pub(super) fn session(&self) -> Result<Arc<Session>> {
        self.running
            .lock()
            .unwrap()
            .session
            .clone()
            .filter(|session| session.is_running())
            .context("请先启动连接")
    }
    pub(super) fn running_config(&self) -> Result<Prepared> {
        self.running
            .lock()
            .unwrap()
            .prepared
            .clone()
            .context("请先启动连接")
    }
    pub fn set_proxy(&self, enabled: bool) -> Result<()> {
        if !enabled {
            return self.restore_proxy();
        }
        let mut saved = self.proxy.lock().unwrap();
        ensure!(self.status().running, "请先启动连接");
        if saved.is_some() && platform::verify_proxy(self.local_port)? {
            return Ok(());
        }
        if let Some(snapshot) = saved.as_ref() {
            snapshot.restore()?;
        }
        *saved = None;
        self.proxy_active.store(false, Ordering::SeqCst);
        let snapshot = platform::enable_proxy(self.local_port)?;
        *saved = Some(snapshot);
        self.proxy_active.store(true, Ordering::SeqCst);
        self.changed();
        Ok(())
    }
    pub(super) fn restore_proxy(&self) -> Result<()> {
        let mut saved = self.proxy.lock().unwrap();
        if let Some(snapshot) = &*saved {
            snapshot.restore()?;
            *saved = None;
            self.proxy_active.store(false, Ordering::SeqCst);
            self.changed();
        }
        Ok(())
    }
    pub fn set_system_proxy_enabled(&self, enabled: bool) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        candidate.settings.system_proxy = enabled;
        self.commit_state(&before, candidate)
    }
}

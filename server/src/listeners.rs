use super::*;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

pub(super) struct RunningListeners {
    config: config::WorkerConfig,
    active: Workers,
    vless: Option<EmbeddedCore>,
}

#[derive(Debug)]
pub(super) enum ReloadError {
    Rejected(anyhow::Error),
    Fatal(anyhow::Error),
}

impl RunningListeners {
    pub(super) async fn start(
        listeners: config::Listeners,
        ssrf_policy: SsrfPolicy,
    ) -> Result<Self> {
        let mut active = Workers::bind(&listeners.workers, ssrf_policy).await?;
        let vless = if listeners.vless.is_empty() {
            None
        } else {
            match EmbeddedCore::start_server(listeners.vless).await {
                Ok(core) => Some(core),
                Err(err) => {
                    active.shutdown().await;
                    return Err(err).context("启动 VLESS 入站");
                }
            }
        };
        Ok(Self {
            config: listeners.workers,
            active,
            vless,
        })
    }

    pub(super) async fn reload(
        &mut self,
        next: config::Listeners,
        ssrf_policy: SsrfPolicy,
    ) -> Result<(), ReloadError> {
        let remove_vless = next.vless.is_empty();
        if !remove_vless {
            EmbeddedCore::check(next.vless.clone())
                .await
                .context("校验新 VLESS 配置")
                .map_err(ReloadError::Rejected)?;
        }

        // SS2022 and Tsubasa can reuse the same ports. Drain both sets before
        // binding, and retain the committed configuration until VLESS commits.
        self.active.shutdown().await;
        let result = async {
            self.active = Workers::bind(&next.workers, ssrf_policy).await?;
            if !remove_vless {
                if let Some(core) = &self.vless {
                    core.reload(next.vless).await.context("重载 VLESS 入站")?;
                } else {
                    self.vless = Some(
                        EmbeddedCore::start_server(next.vless)
                            .await
                            .context("启动新 VLESS 入站")?,
                    );
                }
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(err) = result {
            self.active.shutdown().await;
            self.active = Workers::bind(&self.config, ssrf_policy)
                .await
                .with_context(|| format!("回滚前的重载错误 {err:#}"))
                .map_err(ReloadError::Fatal)?;
            return Err(ReloadError::Rejected(err));
        }
        if remove_vless && let Some(core) = self.vless.take() {
            shutdown_vless(core).await.map_err(ReloadError::Fatal)?;
        }
        self.config = next.workers;
        Ok(())
    }

    pub(super) async fn shutdown(mut self) -> Result<()> {
        self.active.shutdown().await;
        if let Some(core) = self.vless {
            shutdown_vless(core).await?;
        }
        Ok(())
    }
}

struct Workers {
    shutdown_tx: watch::Sender<bool>,
    workers: JoinSet<Result<()>>,
}

impl Workers {
    async fn bind(config: &config::WorkerConfig, ssrf_policy: SsrfPolicy) -> Result<Self> {
        let mut ss_servers = Vec::with_capacity(config.shadowsocks.len());
        for config in &config.shadowsocks {
            let address = config.addr().to_string();
            ss_servers.push(
                shadowsocks_builder(config.clone(), OUTBOUND_CONNECT_TIMEOUT, ssrf_policy)
                    .build()
                    .await
                    .with_context(|| format!("监听 SS2022 {address}"))?,
            );
        }

        let mut tsubasa_servers = Vec::with_capacity(config.tsubasa.len());
        let tsubasa_dialer: Arc<dyn OutboundDialer> =
            Arc::new(ServerOutboundDialer::new(ssrf_policy));
        for config in &config.tsubasa {
            let addr_desc = config
                .listen_addrs
                .first()
                .map(ToString::to_string)
                .unwrap_or_default();
            tsubasa_servers.push(
                TsubasaServer::bind(config.clone(), Arc::clone(&tsubasa_dialer))
                    .await
                    .with_context(|| format!("监听 Tsubasa {addr_desc}"))?,
            );
        }

        let (shutdown_tx, _) = watch::channel(false);
        let mut workers: JoinSet<Result<()>> = JoinSet::new();
        for server in ss_servers {
            let mut rx = shutdown_tx.subscribe();
            let rx_done = shutdown_tx.subscribe();
            workers.spawn(async move {
                server
                    .run_until(async move {
                        let _ = rx.wait_for(|&stop| stop).await;
                    })
                    .await
                    .context("SS2022 监听失败")?;
                if *rx_done.borrow() {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("SS2022 监听已结束"))
                }
            });
        }
        for server in tsubasa_servers {
            let mut rx = shutdown_tx.subscribe();
            let rx_done = shutdown_tx.subscribe();
            workers.spawn(async move {
                server
                    .run_until(async move {
                        let _ = rx.wait_for(|&stop| stop).await;
                    })
                    .await
                    .context("Tsubasa 监听失败")?;
                if *rx_done.borrow() {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("Tsubasa 监听已结束"))
                }
            });
        }
        Ok(Self {
            shutdown_tx,
            workers,
        })
    }

    async fn shutdown(&mut self) {
        let Self {
            shutdown_tx,
            workers,
        } = self;
        let _ = shutdown_tx.send(true);
        let drained = timeout(SHUTDOWN_TIMEOUT, async {
            while workers.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            log::warn!(
                "listener shutdown timed out after {SHUTDOWN_TIMEOUT:?}; aborting remaining tasks"
            );
            workers.shutdown().await;
        }
    }
}
async fn shutdown_vless(core: EmbeddedCore) -> Result<()> {
    match timeout(SHUTDOWN_TIMEOUT, core.shutdown()).await {
        Ok(res) => res.context("停止 VLESS 入站"),
        Err(_) => {
            log::warn!("VLESS listener shutdown timed out after {SHUTDOWN_TIMEOUT:?}");
            Ok(())
        }
    }
}

#[tokio::main]
pub(super) async fn run_server(
    path: &Path,
    listeners: config::Listeners,
    ssrf_policy: SsrfPolicy,
) -> Result<()> {
    shoes::logging::init_multi_logger(
        vec![Box::new(shoes::logging::StderrWriter)],
        vec![shoes::logging::Directive {
            name: None,
            level: listeners.log_level,
        }],
    )
    .map_err(|e| anyhow::anyhow!("初始化日志失败: {e}"))?;

    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;

    let _ssrf_guard = shoes::embedding::install_server_ssrf_policy(ssrf_policy);
    let mut running = RunningListeners::start(listeners, ssrf_policy).await?;

    let result: Result<()> = loop {
        tokio::select! {
            _ = async {
                if let Some(core) = &running.vless {
                    core.closed().await;
                }
            }, if running.vless.is_some() => {
                break Err(anyhow::anyhow!("VLESS 监听已结束"));
            }
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            _ = hup.recv() => {
                match config::Listeners::load(path) {
                    Ok(new_listeners) => {
                        match running.reload(new_listeners, ssrf_policy).await {
                            Ok(()) => log::info!("SIGHUP config reload succeeded"),
                            Err(ReloadError::Rejected(err)) => log::error!("SIGHUP config reload failed; keeping active config: {err:#}"),
                            Err(ReloadError::Fatal(err)) => break Err(err.context("SIGHUP 重载失败，无法恢复监听器")),
                        }
                    }
                    Err(err) => {
                        log::error!("SIGHUP config parse failed; keeping active config: {err:#}");
                    }
                }
            }
            Some(result) = running.active.workers.join_next(), if !running.active.workers.is_empty() => {
                break result.context("监听任务异常").and_then(|r| r);
            }
        }
    };

    let shutdown_res = running.shutdown().await;
    result.and(shutdown_res)
}

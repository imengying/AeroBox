//! Configuration-file and signal adapters for the application-owned Session.
//! No listener, DNS, controller or network recovery lifecycle lives here.

use super::*;
use crate::runtime::session::{CancellationToken, Session};

fn observe(event: ConfigEvent) -> bool {
    match event {
        ConfigEvent::Activated => println!("Servers ready"),
        ConfigEvent::Waiting => println!("Network unavailable; waiting for underlay"),
        ConfigEvent::Rejected(message) => {
            eprintln!("{message}");
            return true;
        }
        ConfigEvent::Recovered => println!("Network reconnected"),
    }
    false
}

async fn changed(watches: &parking_lot::Mutex<ConfigWatches>, changes: &mut mpsc::Receiver<()>) {
    std::future::poll_fn(|cx| {
        if changes.poll_recv(cx).is_ready() {
            return std::task::Poll::Ready(());
        }
        watches.lock().recovery_changes.poll_recv(cx).map(|_| ())
    })
    .await
}

pub(crate) async fn run_fixture(
    paths: Vec<String>,
    dry_run: bool,
    no_reload: bool,
) -> io::Result<()> {
    if dry_run {
        let configs = config::load_config_files(&paths).await?;
        validate_configs(&paths, configs, &mut |_, _, _| {}).await?;
        println!("Configuration valid");
        return Ok(());
    }
    let mut shutdown = ShutdownSignals::new()?;
    let mut reload = ReloadSignal::new()?;
    let (change_tx, mut changes) = mpsc::channel(1);
    let watches = std::sync::Arc::new(parking_lot::Mutex::new(ConfigWatches::new(
        &paths, change_tx, no_reload,
    )?));
    let configs = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(()),
        result = config::load_config_files(&paths) => result?,
    };
    let cancelled = CancellationToken::new();
    let (events, mut observations) = mpsc::unbounded_channel();
    let source = ConfigSource {
        paths: paths.clone(),
        watches: Some(watches.clone()),
        events: Some(events),
    };
    let starting = Session::start_with_source(configs, cancelled.clone(), source);
    tokio::pin!(starting);
    let session = loop {
        tokio::select! {
            biased;
            _ = shutdown.recv(), if !cancelled.is_cancelled() => cancelled.cancel(),
            Some(event) = observations.recv() => { observe(event); },
            result = &mut starting => match result {
                Ok(session) => break session,
                Err(_) if cancelled.is_cancelled() => return Ok(()),
                Err(error) => return Err(error),
            },
        }
    };
    let mut reload_at = None;
    loop {
        let deadline = reload_at.unwrap_or_else(tokio::time::Instant::now);
        tokio::select! {
            biased;
            _ = shutdown.recv() => break,
            _ = session.stopped() => break,
            Some(event) = observations.recv() => { observe(event); },
            _ = reload.recv() => reload_at = Some(tokio::time::Instant::now()),
            _ = changed(&watches, &mut changes) => {
                reload_at = Some(tokio::time::Instant::now() + RELOAD_DEBOUNCE);
            },
            _ = tokio::time::sleep_until(deadline), if reload_at.is_some() => {
                reload_at = None;
                while changes.try_recv().is_ok() {}
                while watches.lock().recovery_changes.try_recv().is_ok() {}
                // Even invalid YAML may have replaced a symlink target.
                if let Err(error) = watches.lock().refresh() {
                    log::warn!("Could not refresh config watches: {error}");
                }
                let applying = async {
                    let configs = config::load_config_files(&paths).await?;
                    session.reload(configs).await
                };
                tokio::pin!(applying);
                let mut reported = false;
                let result = loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.recv() => {
                            cancelled.cancel();
                            break None;
                        },
                        _ = session.stopped() => break None,
                        Some(event) = observations.recv() => reported |= observe(event),
                        result = &mut applying => break Some(result),
                    }
                };
                match result {
                    None => break,
                    Some(Ok(())) => {},
                    Some(Err(error)) if !reported => {
                        let state = session.network_state();
                        let status = if matches!(state,
                            crate::runtime::session::NetworkState::WaitingForNetwork |
                            crate::runtime::session::NetworkState::Reconnecting
                        ) {
                            "workers unavailable, recovery continues"
                        } else {
                            "current servers retained"
                        };
                        eprintln!("Reload rejected; {status}: {error}");
                    }
                    Some(Err(_)) => {},
                }
            },
        }
    }
    session.shutdown().await
}

//! The application-owned network session.
//!
//! Runtime operations use typed configuration and commands.
//! The runtime owns duplicates of supplied TUN descriptors. Call `shutdown`
//! before destroying the Tokio runtime so connection cleanup can finish.

use crate::config::Config;
pub use crate::runtime::control::flows::{ConnectionSnapshot, ConnectionsSnapshot, Stats};
pub use crate::runtime::control::probes::probe_outbound;
use std::{
    io,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
pub use tokio_util::sync::CancellationToken;

/// Connectivity of the live session, independent of the actor's lifetime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub enum NetworkState {
    Running,
    WaitingForNetwork,
    Reconnecting,
    #[default]
    Stopped,
}

/// An immutable lease/path snapshot for application-owned cache collection.
#[derive(Clone)]
pub struct RuleCacheState {
    pub lease: Option<Arc<crate::network::rule_updater::CacheLease>>,
    pub paths: Vec<std::path::PathBuf>,
}

type Reply<T> = oneshot::Sender<io::Result<T>>;
pub(crate) enum Command {
    Reload(Vec<Config>, Reply<()>),
    RuleCacheState(Reply<RuleCacheState>),
    Stats(Reply<Stats>),
    Connections(Reply<ConnectionsSnapshot>),
    Close(String, Reply<()>),
    UrlTest {
        name: String,
        url: String,
        timeout_ms: u64,
        reply: Reply<u16>,
    },
    Select(String, String, Reply<()>),
    CloseAll(Reply<()>),
    Shutdown(Reply<()>),
}

/// A running network session. Process-wide resource budgets allow one active
/// session; callers must shut it down before starting a replacement.
pub struct Session {
    commands: mpsc::Sender<Command>,
    cancelled: CancellationToken,
    task: Mutex<Option<JoinHandle<io::Result<()>>>>,
    running: watch::Receiver<bool>,
    network_state: watch::Receiver<NetworkState>,
}

impl Session {
    pub async fn check(configs: Vec<Config>) -> io::Result<()> {
        crate::runtime::process::check_session(configs).await
    }

    pub async fn start(configs: Vec<Config>) -> io::Result<Self> {
        Box::pin(Self::start_cancellable(configs, CancellationToken::new())).await
    }

    pub async fn start_cancellable(
        configs: Vec<Config>,
        cancelled: CancellationToken,
    ) -> io::Result<Self> {
        Box::pin(Self::start_with_source(
            configs,
            cancelled,
            Default::default(),
        ))
        .await
    }

    pub(crate) async fn start_with_source(
        configs: Vec<Config>,
        cancelled: CancellationToken,
        source: crate::runtime::process::ConfigSource,
    ) -> io::Result<Self> {
        let context = SessionLease::acquire()?;
        let (network, network_state) = watch::channel(NetworkState::Reconnecting);
        // Runtime setup contains protocol compilers and recovery state machines.
        // Keep those futures out of every caller's stack frame, including callers
        // that construct another proxy chain after startup on the same thread.
        let process = Box::pin(crate::runtime::process::NetworkProcess::start(
            configs,
            &cancelled,
            network.clone(),
            source,
        ))
        .await?;
        let (commands, receiver) = mpsc::channel(32);
        let (state, running) = watch::channel(true);
        let task = tokio::spawn(async move {
            struct RunningFlag(watch::Sender<bool>, watch::Sender<NetworkState>);
            impl Drop for RunningFlag {
                fn drop(&mut self) {
                    self.0.send_replace(false);
                    self.1.send_replace(NetworkState::Stopped);
                }
            }
            let _running = RunningFlag(state, network);
            Box::pin(process.run(receiver, context)).await
        });
        Ok(Self {
            commands,
            cancelled,
            task: Mutex::new(Some(task)),
            running,
            network_state,
        })
    }

    pub fn is_running(&self) -> bool {
        *self.running.borrow()
    }

    pub fn network_state(&self) -> NetworkState {
        *self.network_state.borrow()
    }

    pub fn subscribe_network_state(&self) -> watch::Receiver<NetworkState> {
        self.network_state.clone()
    }

    /// Completes on normal shutdown, runtime failure, cancellation or panic.
    /// The last value is retained, so subscribing after termination cannot miss it.
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut running = self.running.clone();
        async move {
            loop {
                if !*running.borrow_and_update() || running.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    async fn request<T>(&self, make: impl FnOnce(Reply<T>) -> Command) -> io::Result<T> {
        let (reply, received) = oneshot::channel();
        self.commands
            .send(make(reply))
            .await
            .map_err(|_| stopped())?;
        received.await.map_err(|_| stopped())?
    }

    /// Accepts a validated configuration. While offline, it replaces the pending
    /// configuration and activates on recovery; NetworkState reports readiness.
    /// Activation failures retain the accepted candidate for retry. Rejected
    /// candidates preserve the active and pending configurations.
    pub async fn reload(&self, configs: Vec<Config>) -> io::Result<()> {
        self.request(|reply| Command::Reload(configs, reply)).await
    }
    pub async fn rule_cache_state(&self) -> io::Result<RuleCacheState> {
        self.request(Command::RuleCacheState).await
    }

    pub async fn stats(&self) -> io::Result<Stats> {
        self.request(Command::Stats).await
    }
    /// At most 500 live connection records; totals include every tracked flow.
    pub async fn connections(&self) -> io::Result<ConnectionsSnapshot> {
        self.request(Command::Connections).await
    }
    pub async fn close_connection(&self, id: String) -> io::Result<()> {
        self.request(|reply| Command::Close(id, reply)).await
    }
    pub async fn urltest(&self, name: String, url: String, timeout_ms: u64) -> io::Result<u16> {
        self.request(|reply| Command::UrlTest {
            name,
            url,
            timeout_ms,
            reply,
        })
        .await
    }
    pub async fn select(&self, group: String, member: String) -> io::Result<()> {
        self.request(|reply| Command::Select(group, member, reply))
            .await
    }
    pub async fn close_all(&self) -> io::Result<()> {
        self.request(Command::CloseAll).await
    }
    pub async fn shutdown(&self) -> io::Result<()> {
        let mut task = self.task.lock().await;
        let Some(worker) = task.take() else {
            return Ok(());
        };
        // Interrupt DNS/bootstrap work as well as the command loop. Cleanup stays
        // owned by the worker and completes before the lease is released.
        self.cancelled.cancel();
        let _ = self.request(Command::Shutdown).await;
        worker.await.map_err(io::Error::other)?
    }
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "network session is stopped")
}

pub(crate) struct SessionLease {
    _lease: OwnedSemaphorePermit,
}

impl SessionLease {
    fn acquire() -> io::Result<Self> {
        static ACTIVE: OnceLock<Arc<Semaphore>> = OnceLock::new();
        let lease = ACTIVE
            .get_or_init(|| Arc::new(Semaphore::new(1)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a network session is already active",
                )
            })?;
        Ok(Self { _lease: lease })
    }
}

static DNS_CACHE: AtomicBool = AtomicBool::new(true);
/// Cache preference is applied to new resolver generations during start/reload.
pub fn set_dns_cache(enabled: bool) {
    DNS_CACHE.store(enabled, Ordering::Release);
}
pub(crate) fn dns_cache_enabled() -> bool {
    DNS_CACHE.load(Ordering::Acquire)
}

static STATE_DIRECTORY: parking_lot::RwLock<Option<std::path::PathBuf>> =
    parking_lot::RwLock::new(None);
pub fn set_state_directory(path: std::path::PathBuf) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "network state directory must be absolute",
        ));
    }
    *STATE_DIRECTORY.write() = Some(path);
    Ok(())
}
#[cfg(any(test, all(target_os = "linux", feature = "desktop-linux")))]
pub(crate) fn state_directory() -> std::path::PathBuf {
    STATE_DIRECTORY
        .read()
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/run/aerobox"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_notifies_existing_and_late_subscribers_and_releases_the_session() {
        let session = Session::start(vec![]).await.unwrap();
        let stopped = session.stopped();
        let mut network = session.subscribe_network_state();
        assert!(session.is_running());
        assert_eq!(session.network_state(), NetworkState::Running);
        let second = Session::start(vec![]).await;
        assert!(matches!(second, Err(error) if error.kind() == io::ErrorKind::AlreadyExists));
        session.shutdown().await.unwrap();
        assert!(!session.is_running());
        network.changed().await.unwrap();
        assert_eq!(*network.borrow_and_update(), NetworkState::Stopped);
        assert_eq!(session.network_state(), NetworkState::Stopped);
        tokio::time::timeout(std::time::Duration::from_secs(1), stopped)
            .await
            .expect("existing subscriber missed shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(1), session.stopped())
            .await
            .expect("late subscriber missed shutdown");
        let replacement = Session::start(vec![]).await.unwrap();
        assert!(replacement.is_running());
        replacement.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn physical_network_state_changes_without_ending_the_session() {
        const CHILD: &str = "AEROBOX_SESSION_NETWORK_STATE_TEST";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "runtime::session::tests::physical_network_state_changes_without_ending_the_session",
                CHILD,
                "1",
            );
            return;
        }
        use crate::platform::desktop::{NetworkSession, TEST_NETWORK};
        use std::time::Duration;
        let (changes, events) = mpsc::channel(4);
        let (ack, mut reconciled) = mpsc::channel(4);
        let network = NetworkSession::with_test_events(events, ack);
        let session = TEST_NETWORK
            .scope(
                std::cell::RefCell::new(Some(network)),
                Session::start(vec![]),
            )
            .await
            .unwrap();
        let mut state = session.subscribe_network_state();
        changes.send(Some(false)).await.unwrap();
        reconciled.recv().await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            state.wait_for(|s| *s == NetworkState::WaitingForNetwork),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            session.is_running(),
            "an offline session must still accept commands"
        );
        session.reload(vec![]).await.unwrap();
        assert_eq!(session.network_state(), NetworkState::WaitingForNetwork);
        changes.send(Some(true)).await.unwrap();
        reconciled.recv().await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            state.wait_for(|s| *s == NetworkState::Running),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(session.is_running());
        session.shutdown().await.unwrap();
        assert_eq!(session.network_state(), NetworkState::Stopped);
    }
}

//! Lightweight desktop reads and machine-local window persistence.
use super::{Service, runtime};
use crate::{logs::Logs, model, network, traffic};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::Path,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowGeometry {
    pub width: i32,
    pub height: i32,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            width: 1000,
            height: 680,
        }
    }
}

impl WindowGeometry {
    fn valid(self) -> bool {
        (480..=65_535).contains(&self.width) && (400..=65_535).contains(&self.height)
    }
}

struct WriterState {
    geometry: WindowGeometry,
    dirty: bool,
    closed: bool,
    flush_requested: u64,
    flush_completed: u64,
    flush_error: Option<String>,
}

struct WriterShared {
    state: Mutex<WriterState>,
    changed: Condvar,
    flushed: Condvar,
}

pub(super) struct DesktopState {
    shared: Arc<WriterShared>,
    writer: Option<thread::JoinHandle<()>>,
}

impl DesktopState {
    pub(super) fn new(directory: &Path, logs: Arc<Logs>) -> Self {
        let path = directory.join("window.json");
        let geometry = match read_geometry(&path) {
            Ok(value) => value,
            Err(error) => {
                logs.push(log::Level::Error, &format!("读取窗口状态失败：{error:#}"));
                WindowGeometry::default()
            }
        };
        let initial = geometry;
        // Coalesce pending resize notifications onto a single shared state and
        // park on a Condvar (no channel-context heap allocations on first park).
        let shared = Arc::new(WriterShared {
            state: Mutex::new(WriterState {
                geometry,
                dirty: false,
                closed: false,
                flush_requested: 0,
                flush_completed: 0,
                flush_error: None,
            }),
            changed: Condvar::new(),
            flushed: Condvar::new(),
        });
        let worker = shared.clone();
        let writer = thread::Builder::new()
            .name("aerobox-window".into())
            .spawn(move || {
                // An activation forwarded to the primary instance creates no
                // window. Its final flush must never overwrite that instance's
                // newer geometry with the values read during process startup.
                let mut persisted = initial;
                let mut state = worker.state.lock().unwrap();
                loop {
                    while !state.dirty
                        && state.flush_requested == state.flush_completed
                        && !state.closed
                    {
                        state = worker.changed.wait(state).unwrap();
                    }
                    if !state.dirty
                        && state.flush_requested == state.flush_completed
                        && state.closed
                    {
                        break;
                    }
                    let current = state.geometry;
                    let flush_target = state.flush_requested;
                    state.dirty = false;
                    drop(state);

                    let result = if persisted == current {
                        Ok(())
                    } else {
                        write_geometry(&path, current).map(|()| persisted = current)
                    };
                    if let Err(error) = &result {
                        logs.push(log::Level::Error, &format!("保存窗口状态失败：{error:#}"));
                    }

                    state = worker.state.lock().unwrap();
                    if flush_target > state.flush_completed {
                        state.flush_error = result.err().map(|error| format!("{error:#}"));
                        state.flush_completed = flush_target;
                        worker.flushed.notify_all();
                    }
                }
            })
            .expect("window state writer");
        Self {
            shared,
            writer: Some(writer),
        }
    }

    fn current(&self) -> WindowGeometry {
        self.shared.state.lock().unwrap().geometry
    }

    fn update(&self, geometry: WindowGeometry) {
        if !geometry.valid() {
            return;
        }
        let mut state = self.shared.state.lock().unwrap();
        if state.geometry == geometry {
            return;
        }
        state.geometry = geometry;
        state.dirty = true;
        self.shared.changed.notify_one();
    }

    fn flush(&self) -> Result<()> {
        let mut state = self.shared.state.lock().unwrap();
        anyhow::ensure!(!state.closed, "窗口状态已关闭");
        state.flush_requested += 1;
        let target = state.flush_requested;
        self.shared.changed.notify_one();
        while state.flush_completed < target {
            anyhow::ensure!(!state.closed, "窗口状态保存任务已结束");
            state = self.shared.flushed.wait(state).unwrap();
        }
        match &state.flush_error {
            Some(error) => Err(anyhow::Error::msg(error.clone())),
            None => Ok(()),
        }
    }
}

impl Drop for DesktopState {
    fn drop(&mut self) {
        {
            let mut state = self.shared.state.lock().unwrap();
            state.closed = true;
            self.shared.changed.notify_one();
            self.shared.flushed.notify_all();
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

fn read_geometry(path: &Path) -> Result<WindowGeometry> {
    match fs::read(path) {
        Ok(bytes) => {
            let value: WindowGeometry = serde_json::from_slice(&bytes)?;
            anyhow::ensure!(value.valid(), "窗口尺寸无效");
            Ok(value)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(WindowGeometry::default()),
        Err(error) => Err(error.into()),
    }
}

fn write_geometry(path: &Path, geometry: WindowGeometry) -> Result<()> {
    model::atomic_write(path, &serde_json::to_vec(&geometry)?, 0o600)
}

pub struct HomeState {
    pub settings: model::Settings,
    pub selected_node: Option<String>,
    pub can_start: bool,
}

pub struct DashboardSample {
    pub at: Instant,
    pub generation: Option<u64>,
    pub memory: Option<network::MemoryUsage>,
    pub traffic: Option<Result<traffic::Counters>>,
    pub mode: crate::model::RoutingMode,
}

impl Service {
    pub fn settings(&self) -> model::Settings {
        self.store.lock().unwrap().state.settings.clone()
    }

    pub fn home_state(&self) -> HomeState {
        let store = self.store.lock().unwrap();
        let state = &store.state;
        let selected = state
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == state.settings.active_subscription);
        HomeState {
            settings: state.settings.clone(),
            selected_node: selected.and_then(|subscription| subscription.selected_node.clone()),
            can_start: selected
                .is_some_and(|subscription| model::has_selectable_node(&subscription.nodes)),
        }
    }

    pub fn window_geometry(&self) -> WindowGeometry {
        self.desktop.current()
    }

    pub fn save_window_geometry(&self, width: i32, height: i32) {
        self.desktop.update(WindowGeometry { width, height });
    }

    /// Call after the Slint event loop has ended. Normal resize saves are queued.
    pub fn flush_window_geometry(&self) -> Result<()> {
        self.desktop.flush()
    }

    /// Shared multi-threaded Tokio executor used by both the network runtime
    /// and asynchronous desktop UI tasks.
    pub fn executor() -> &'static tokio::runtime::Handle {
        runtime::executor().handle()
    }

    /// Reuse the blocking pool and await one completion instead of creating a
    /// new OS thread and polling a channel for every dashboard heartbeat.
    pub async fn dashboard_sample(self: &Arc<Self>, memory: bool) -> Result<DashboardSample> {
        let service = self.clone();
        runtime::executor()
            .spawn_blocking(move || {
                let status = service.status();
                let memory = memory.then(|| service.memory_usage());
                let traffic = status.running.then(|| service.traffic());
                DashboardSample {
                    at: Instant::now(),
                    generation: status.generation,
                    memory,
                    traffic,
                    mode: service.runtime_mode(),
                }
            })
            .await
            .context("统计读取任务意外结束")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_geometry_is_coalesced_and_never_rewrites_application_state() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state.json");
        fs::write(&state_path, b"application-state-marker").unwrap();
        let logs = Arc::new(Logs::new(directory.path(), log::LevelFilter::Error));
        let desktop = DesktopState::new(directory.path(), logs.clone());
        for width in 500..1500 {
            desktop.update(WindowGeometry { width, height: 700 });
        }
        desktop.flush().unwrap();
        drop(desktop);
        let reopened = DesktopState::new(directory.path(), logs);
        assert_eq!(
            reopened.current(),
            WindowGeometry {
                width: 1499,
                height: 700
            }
        );
        assert_eq!(fs::read(state_path).unwrap(), b"application-state-marker");
    }

    #[test]
    fn geometry_failures_are_reported_and_can_be_retried() {
        let directory = tempfile::tempdir().unwrap();
        let blocked = directory.path().join("window.json");
        fs::create_dir(&blocked).unwrap();
        let desktop = DesktopState::new(
            directory.path(),
            Arc::new(Logs::new(directory.path(), log::LevelFilter::Error)),
        );
        desktop.update(WindowGeometry {
            width: 1200,
            height: 800,
        });
        assert!(desktop.flush().is_err());
        fs::remove_dir(blocked).unwrap();
        desktop.flush().unwrap();
        assert_eq!(
            read_geometry(&directory.path().join("window.json")).unwrap(),
            WindowGeometry {
                width: 1200,
                height: 800
            }
        );
    }
}

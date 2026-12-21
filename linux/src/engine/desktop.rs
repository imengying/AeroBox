//! Lightweight desktop reads and machine-local window persistence.
use super::{Service, runtime};
use crate::{logs::Logs, model, network, traffic};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex, mpsc},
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

enum Write {
    Changed,
    Flush(mpsc::Sender<std::result::Result<(), String>>),
}

pub(super) struct DesktopState {
    geometry: Arc<Mutex<WindowGeometry>>,
    writes: Option<mpsc::SyncSender<Write>>,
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
        let geometry = Arc::new(Mutex::new(geometry));
        let latest = geometry.clone();
        // A single pending notification represents the newest dimensions. There
        // is no timer, full application snapshot, or filesystem work on the UI thread.
        let (tx, rx) = mpsc::sync_channel(1);
        let writer = thread::Builder::new()
            .name("aerobox-window".into())
            .spawn(move || {
                // An activation forwarded to the primary instance creates no
                // window. Its final flush must never overwrite that instance's
                // newer geometry with the values read during process startup.
                let mut persisted = initial;
                while let Ok(message) = rx.recv() {
                    let current = *latest.lock().unwrap();
                    let result = if persisted == current {
                        Ok(())
                    } else {
                        write_geometry(&path, current).map(|()| persisted = current)
                    };
                    if let Err(error) = &result {
                        logs.push(log::Level::Error, &format!("保存窗口状态失败：{error:#}"));
                    }
                    if let Write::Flush(reply) = message {
                        let _ = reply.send(result.map_err(|error| format!("{error:#}")));
                    }
                }
            })
            .expect("window state writer");
        Self {
            geometry,
            writes: Some(tx),
            writer: Some(writer),
        }
    }

    fn update(&self, geometry: WindowGeometry) {
        if !geometry.valid() {
            return;
        }
        let mut current = self.geometry.lock().unwrap();
        if *current == geometry {
            return;
        }
        *current = geometry;
        drop(current);
        if let Some(writes) = &self.writes {
            let _ = writes.try_send(Write::Changed);
        }
    }

    fn flush(&self) -> Result<()> {
        let (tx, rx) = mpsc::channel();
        self.writes
            .as_ref()
            .context("窗口状态已关闭")?
            .send(Write::Flush(tx))
            .context("窗口状态保存任务已结束")?;
        rx.recv()
            .context("窗口状态保存任务已结束")?
            .map_err(anyhow::Error::msg)
    }
}

impl Drop for DesktopState {
    fn drop(&mut self) {
        self.writes.take();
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
        *self.desktop.geometry.lock().unwrap()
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
            *reopened.geometry.lock().unwrap(),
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

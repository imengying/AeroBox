use super::{AppController, ConnectionItem, format};
use aerobox_for_linux::engine::ConnectionSnapshot;
use slint::{ModelRc, VecModel};
use std::{path::Path, rc::Rc};

#[derive(Default)]
pub struct ConnectionsState {
    pub raw: Vec<ConnectionSnapshot>,
}

impl AppController {
    pub fn refresh_connections(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let running = self.service.status().running;
        win.set_connections_running(running);
        if !running {
            self.connections.borrow_mut().raw.clear();
            win.set_connections_loading(false);
            win.set_connections_total_count(0);
            win.set_connections_list(ModelRc::new(VecModel::<ConnectionItem>::default()));
            return;
        }
        win.set_connections_loading(true);
        let service = self.service.clone();
        std::thread::spawn(move || {
            let result = service.connections();
            Self::invoke_on_ui(move |ctrl| {
                let Some(win) = ctrl.window() else { return };
                win.set_connections_loading(false);
                match result {
                    Ok(list) => {
                        ctrl.connections.borrow_mut().raw = list;
                        ctrl.apply_connections_filter();
                    }
                    Err(err) => {
                        ctrl.connections.borrow_mut().raw.clear();
                        ctrl.apply_connections_filter();
                        if ctrl.service.status().running {
                            ctrl.show_error("读取连接失败", &err);
                        }
                    }
                }
            });
        });
    }

    pub fn apply_connections_filter(&self) {
        let Some(win) = self.window() else { return };
        let query = win.get_connections_search().to_lowercase();
        let query = query.trim();
        let state = self.connections.borrow();
        win.set_connections_total_count(state.raw.len() as i32);

        let items: Vec<ConnectionItem> = state
            .raw
            .iter()
            .filter(|c| {
                if query.is_empty() {
                    return true;
                }
                let host = if c.metadata.host.is_empty() {
                    &c.metadata.destination_ip
                } else {
                    &c.metadata.host
                };
                let process = if c.metadata.process_path.is_empty() {
                    &c.metadata.process
                } else {
                    &c.metadata.process_path
                };
                host.to_lowercase().contains(query)
                    || process.to_lowercase().contains(query)
                    || c.metadata.source_ip.to_lowercase().contains(query)
            })
            .map(|c| {
                let host = if c.metadata.host.is_empty() {
                    format!(
                        "{}:{}",
                        c.metadata.destination_ip, c.metadata.destination_port
                    )
                } else {
                    c.metadata.host.clone()
                };
                let proc_raw = if c.metadata.process_path.is_empty() {
                    &c.metadata.process
                } else {
                    &c.metadata.process_path
                };
                let proc_name = Path::new(proc_raw)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(proc_raw);
                let mut parts = vec![c.metadata.network.to_uppercase()];
                if !c.chains.is_empty() {
                    parts.push(c.chains.join(" → "));
                }
                if !proc_name.is_empty() {
                    parts.push(proc_name.to_owned());
                }
                ConnectionItem {
                    id: c.id.clone().into(),
                    host: host.into(),
                    meta: parts.join(" · ").into(),
                    download_text: format!("↓ {}", format::bytes(c.download)).into(),
                    upload_text: format!("↑ {}", format::bytes(c.upload)).into(),
                }
            })
            .collect();

        win.set_connections_list(ModelRc::new(VecModel::from(items)));
    }

    pub fn close_connection(self: &Rc<Self>, id: String) {
        let service = self.service.clone();
        self.spawn_job(
            move || service.close_connection(&id),
            move |ctrl, result| {
                if let Err(err) = result {
                    ctrl.show_error("关闭连接失败", &err);
                }
                ctrl.refresh_connections();
            },
        );
    }

    pub fn close_all_connections(self: &Rc<Self>) {
        let service = self.service.clone();
        self.spawn_job(
            move || service.close_all_connections(),
            move |ctrl, result| {
                match result {
                    Ok(()) => ctrl.show_toast("所有连接已关闭"),
                    Err(err) => ctrl.show_error("关闭连接失败", &err),
                }
                ctrl.refresh_connections();
            },
        );
    }
}

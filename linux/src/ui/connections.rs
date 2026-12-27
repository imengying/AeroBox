use super::{AppController, ConnectionItem, FeedbackSlot, format};
use aerobox_for_linux::engine::{ConnectionSnapshot, Service};
use std::{path::Path, rc::Rc};

#[derive(Default)]
pub struct ConnectionsState {
    pub raw: Vec<ConnectionSnapshot>,
    generation: Option<u64>,
    request: u64,
}

fn endpoint(ip: &str, port: &str) -> String {
    if port.is_empty() || ip.is_empty() {
        return ip.to_owned();
    }
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

impl AppController {
    pub fn refresh_connections(self: &Rc<Self>, manual: bool) {
        let Some(win) = self.window() else { return };
        if manual {
            self.clear_feedback(FeedbackSlot::ConnsRefresh);
        }
        let generation = self.service.status().generation;
        let mut state = self.connections.borrow_mut();
        state.request += 1;
        let request = state.request;
        if state.generation != generation {
            state.raw.clear();
            state.generation = generation;
            win.set_connections_total_count(0);
            self.conns_model.set_vec(Vec::new());
        }
        drop(state);
        win.set_connections_running(generation.is_some());
        win.set_connections_loading(generation.is_some());
        if generation.is_none() {
            return;
        }
        let service = self.service.clone();
        Service::executor().spawn_blocking(move || {
            let result = service.connections();
            Self::invoke_on_ui(move |ctrl| {
                let Some(win) = ctrl.window() else { return };
                if ctrl.connections.borrow().request != request {
                    return;
                }
                win.set_connections_loading(false);
                let list = match result {
                    Ok(list) => {
                        if manual {
                            ctrl.flash_feedback(FeedbackSlot::ConnsRefresh, 1);
                        }
                        list
                    }
                    Err(err) => {
                        if ctrl.service.status().running {
                            if manual {
                                ctrl.flash_feedback_error(
                                    FeedbackSlot::ConnsRefresh,
                                    "读取连接失败",
                                    "刷新失败",
                                    &err,
                                );
                            } else {
                                ctrl.service.log_error(format!("读取连接失败: {err:#}"));
                                ctrl.show_toast(&format!("读取连接失败，{err:#}"));
                            }
                        }
                        Vec::new()
                    }
                };
                ctrl.connections.borrow_mut().raw = list;
                ctrl.apply_connections_filter();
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
                let m = &c.metadata;
                [
                    &m.host,
                    &m.sniff_host,
                    &m.destination_ip,
                    &m.remote_destination,
                    &m.source_ip,
                    &m.process_path,
                    &m.process,
                    &m.network,
                ]
                .into_iter()
                .chain(&c.chains)
                .any(|value| value.to_lowercase().contains(query))
            })
            .map(|c| {
                let m = &c.metadata;
                let host = [&m.host, &m.sniff_host, &m.remote_destination]
                    .into_iter()
                    .find(|v| !v.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| endpoint(&m.destination_ip, &m.destination_port));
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

        self.conns_model.set_vec(items);
    }

    pub fn close_connection(self: &Rc<Self>, id: String) {
        let service = self.service.clone();
        self.spawn_job(
            move || service.close_connection(&id),
            move |ctrl, result| {
                if let Err(err) = result {
                    ctrl.service.log_error(format!("关闭连接失败: {err:#}"));
                    ctrl.show_toast(&format!("关闭失败，{err:#}"));
                }
                ctrl.refresh_connections(false);
            },
        );
    }

    pub fn close_all_connections(self: &Rc<Self>) {
        let Some(generation) = self.connections.borrow().generation else {
            return;
        };
        self.clear_feedback(FeedbackSlot::ConnsCloseAll);
        let service = self.service.clone();
        self.spawn_job(
            move || service.close_all_connections(generation),
            move |ctrl, result| {
                match result {
                    Ok(()) => ctrl.flash_feedback(FeedbackSlot::ConnsCloseAll, 1),
                    Err(err) => ctrl.flash_feedback_error(
                        FeedbackSlot::ConnsCloseAll,
                        "关闭连接失败",
                        "关闭失败",
                        &err,
                    ),
                }
                ctrl.refresh_connections(false);
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_endpoints_format_ip_and_port_without_ambiguity() {
        assert_eq!(endpoint("2001:db8::1", "443"), "[2001:db8::1]:443");
        assert_eq!(endpoint("[::1]", "80"), "[::1]:80");
        assert_eq!(endpoint("192.0.2.1", "80"), "192.0.2.1:80");
        assert_eq!(endpoint("::1", ""), "::1");
    }
}

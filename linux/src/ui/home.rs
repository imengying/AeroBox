use super::{AppController, format};
use aerobox_for_linux::{
    engine::Service, model::RoutingMode, net::runtime::session::NetworkState, network, traffic,
};
use std::{
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitIpKey {
    generation: Option<u64>,
    subscription: String,
    node: Option<String>,
    mode: RoutingMode,
    ipv6: bool,
}

#[derive(Default)]
pub struct HomeState {
    pub rates: traffic::RateMeter,
    pub memory_at: Option<Instant>,
    pub sample_pending: bool,
    pub ip_key: Option<ExitIpKey>,
    pub cached_ip: Option<network::NetworkInfo>,
    pub ip_probing: bool,
    pub probe_seq: Arc<AtomicU64>,
    pub last_network_state: NetworkState,
    pub start_in_flight: bool,
    pub tun_in_flight: bool,
    pub mode_in_flight: bool,
}

impl AppController {
    pub fn refresh_home(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let home_state = self.service.home_state();
        let status = self.service.status();
        let mode = self.service.runtime_mode();

        let (in_flight, mode_in_flight) = {
            let hs = self.home.borrow();
            (hs.start_in_flight || hs.tun_in_flight, hs.mode_in_flight)
        };

        let node_title = home_state
            .selected_node
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("未选择节点");
        win.set_home_node_title(node_title.into());
        win.set_home_can_start(home_state.can_start);
        if !mode_in_flight {
            win.set_home_routing_mode_index(
                if mode == aerobox_for_linux::model::RoutingMode::Global {
                    1
                } else {
                    0
                },
            );
        }
        if !in_flight {
            win.set_home_running(status.running);
            win.set_home_system_proxy(if status.running {
                status.proxy
            } else {
                home_state.settings.system_proxy
            });
            win.set_home_tun_enabled(home_state.settings.tun_enabled);
        }
        win.set_home_uptime_text(format::duration(status.uptime).into());

        if !status.running {
            self.home.borrow_mut().rates.clear();
            win.set_home_upload_speed("—".into());
            win.set_home_upload_unit("B/s".into());
            win.set_home_upload_total("累计 —".into());
            win.set_home_download_speed("—".into());
            win.set_home_download_unit("B/s".into());
            win.set_home_download_total("累计 —".into());
            win.set_home_connections_text("—".into());
        }

        let key = ExitIpKey {
            generation: status.generation,
            subscription: home_state.settings.active_subscription.clone(),
            node: home_state.selected_node.clone(),
            mode,
            ipv6: home_state.settings.ipv6,
        };

        let mut should_auto_probe = false;
        {
            let mut hs = self.home.borrow_mut();
            let waiting = matches!(
                status.network_state,
                NetworkState::WaitingForNetwork | NetworkState::Reconnecting
            );
            let was_waiting = matches!(
                hs.last_network_state,
                NetworkState::WaitingForNetwork | NetworkState::Reconnecting
            );
            hs.last_network_state = status.network_state;

            if waiting {
                hs.cached_ip = None;
                hs.ip_probing = false;
                hs.probe_seq.fetch_add(1, Ordering::SeqCst);
                hs.rates.clear();
                win.set_home_exit_ip(
                    if status.network_state == NetworkState::WaitingForNetwork {
                        "等待网络…"
                    } else {
                        "恢复连接中…"
                    }
                    .into(),
                );
                win.set_home_exit_ipv6("".into());
                win.set_home_ip_can_probe(false);
            } else {
                let key_changed = hs.ip_key.as_ref() != Some(&key);
                if key_changed || was_waiting {
                    hs.ip_key = Some(key);
                    hs.cached_ip = None;
                    hs.ip_probing = false;
                    hs.probe_seq.fetch_add(1, Ordering::SeqCst);
                    win.set_home_exit_ip("—".into());
                    win.set_home_exit_ipv6("".into());
                    win.set_home_ip_can_probe(true);
                    should_auto_probe = home_state.settings.auto_detect_ip;
                } else if let Some(info) = hs.cached_ip.clone() {
                    apply_exit_ip(&win, &info, home_state.settings.ipv6);
                    win.set_home_ip_can_probe(!hs.ip_probing);
                } else {
                    win.set_home_ip_can_probe(!hs.ip_probing);
                }
            }
        }

        if should_auto_probe {
            self.start_ip_probe();
        }
    }

    pub fn tick_home(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let status = self.service.status();
        win.set_home_uptime_text(format::duration(status.uptime).into());

        let (memory_due, should_sample) = {
            let mut hs = self.home.borrow_mut();
            let mem_due = hs
                .memory_at
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(2));
            if hs.sample_pending || (!status.running && !mem_due) {
                (false, false)
            } else {
                hs.sample_pending = true;
                if mem_due {
                    hs.memory_at = Some(Instant::now());
                }
                (mem_due, true)
            }
        };

        if !should_sample {
            return;
        }

        let service = self.service.clone();
        Service::executor().spawn(async move {
            let sample = service.dashboard_sample(memory_due).await;
            Self::invoke_on_ui(move |ctrl| {
                ctrl.home.borrow_mut().sample_pending = false;
                let Some(win) = ctrl.window() else { return };
                let Ok(sample) = sample else { return };
                if let Some(bytes) = sample.memory.and_then(|mem| mem.total_bytes) {
                    win.set_home_memory_text(format::bytes(bytes).into());
                }
                if sample.generation != ctrl.service.status().generation {
                    return;
                }
                if ctrl.jobs.get() == 0 {
                    win.set_home_routing_mode_index(
                        if sample.mode == aerobox_for_linux::model::RoutingMode::Global {
                            1
                        } else {
                            0
                        },
                    );
                }
                match sample.traffic {
                    Some(Ok(counters)) => {
                        if let Some(rates) =
                            ctrl.home.borrow_mut().rates.record(sample.at, counters)
                        {
                            let (up_num, up_unit) = format::speed_parts(rates.upload);
                            let (dn_num, dn_unit) = format::speed_parts(rates.download);
                            win.set_home_upload_speed(up_num.into());
                            win.set_home_upload_unit(up_unit.into());
                            win.set_home_download_speed(dn_num.into());
                            win.set_home_download_unit(dn_unit.into());
                        }
                        win.set_home_upload_total(
                            format!("累计 {}", format::bytes(counters.upload)).into(),
                        );
                        win.set_home_download_total(
                            format!("累计 {}", format::bytes(counters.download)).into(),
                        );
                        win.set_home_connections_text(counters.connections.to_string().into());
                    }
                    Some(Err(_)) | None => {
                        ctrl.home.borrow_mut().rates.clear();
                        win.set_home_upload_speed("—".into());
                        win.set_home_download_speed("—".into());
                        win.set_home_connections_text("—".into());
                    }
                }
            });
        });
    }

    pub fn start_ip_probe(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let status = self.service.status();
        if matches!(
            status.network_state,
            NetworkState::WaitingForNetwork | NetworkState::Reconnecting
        ) {
            return;
        }
        let ipv6 = self.service.settings().ipv6;
        let seq = {
            let mut hs = self.home.borrow_mut();
            if hs.ip_probing {
                return;
            }
            hs.ip_probing = true;
            hs.probe_seq.fetch_add(1, Ordering::SeqCst) + 1
        };
        win.set_home_exit_ip("检测中…".into());
        win.set_home_exit_ipv6("".into());
        win.set_home_ip_can_probe(false);

        let service = self.service.clone();
        let seq_ref = self.home.borrow().probe_seq.clone();
        Service::executor().spawn_blocking(move || {
            let result = service.network_info_updates(|partial| {
                if seq_ref.load(Ordering::SeqCst) != seq {
                    return;
                }
                let info = partial.clone();
                let seq_ref = seq_ref.clone();
                Self::invoke_on_ui(move |ctrl| {
                    if seq_ref.load(Ordering::SeqCst) != seq {
                        return;
                    }
                    if let Some(win) = ctrl.window() {
                        apply_exit_ip(&win, &info, ipv6);
                    }
                });
            });
            Self::invoke_on_ui(move |ctrl| {
                if seq_ref.load(Ordering::SeqCst) != seq {
                    return;
                }
                ctrl.home.borrow_mut().ip_probing = false;
                let Some(win) = ctrl.window() else { return };
                win.set_home_ip_can_probe(true);
                match result {
                    Ok(info) => {
                        apply_exit_ip(&win, &info, ipv6);
                        ctrl.home.borrow_mut().cached_ip = Some(info);
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        win.set_home_exit_ip(
                            if msg.contains("已变化") {
                                "点击重新检测"
                            } else {
                                "检测失败"
                            }
                            .into(),
                        );
                        win.set_home_exit_ipv6("".into());
                    }
                }
            });
        });
    }

    pub fn home_toggle_start(self: &Rc<Self>) {
        let running = self.service.status().running;
        {
            let mut hs = self.home.borrow_mut();
            if hs.start_in_flight || (!running && self.jobs.get() > 0) {
                return;
            }
            hs.start_in_flight = true;
        }
        let service = self.service.clone();
        self.spawn_job(
            move || {
                if running {
                    service.stop()
                } else {
                    if service.settings().tun_enabled {
                        service.set_tun_enabled(true)?;
                    }
                    service.start()
                }
            },
            move |ctrl, result| {
                ctrl.home.borrow_mut().start_in_flight = false;
                if let Err(err) = result {
                    ctrl.show_error("操作失败", &err);
                }
                ctrl.refresh_home();
                if ctrl.active_page() == 4 {
                    ctrl.refresh_connections(false);
                }
            },
        );
    }

    pub fn home_set_routing_mode(self: &Rc<Self>, idx: i32) {
        if self.jobs.get() > 0 {
            self.refresh_home();
            return;
        }
        let mode = if idx == 1 {
            aerobox_for_linux::model::RoutingMode::Global
        } else {
            aerobox_for_linux::model::RoutingMode::Rule
        };
        if self.service.runtime_mode() == mode {
            return;
        }
        self.home.borrow_mut().mode_in_flight = true;
        if let Some(win) = self.window() {
            win.set_home_routing_mode_index(idx);
        }
        let service = self.service.clone();
        self.spawn_job(
            move || service.set_routing_mode(mode.as_str()),
            move |ctrl, result| {
                ctrl.home.borrow_mut().mode_in_flight = false;
                if let Err(err) = result {
                    ctrl.show_error("切换失败", &err);
                }
                ctrl.refresh_home();
            },
        );
    }

    pub fn home_toggle_system_proxy(self: &Rc<Self>, enabled: bool) {
        if self.jobs.get() > 0 {
            self.refresh_home();
            return;
        }
        if let Some(win) = self.window() {
            win.set_home_system_proxy(enabled);
        }
        let service = self.service.clone();
        self.spawn_job(
            move || service.set_system_proxy_enabled(enabled),
            move |ctrl, result| {
                if let Err(err) = result {
                    ctrl.show_error("设置失败", &err);
                }
                ctrl.refresh_home();
            },
        );
    }

    pub fn home_toggle_tun(self: &Rc<Self>, enabled: bool) {
        if self.jobs.get() > 0 {
            self.refresh_home();
            return;
        }
        self.home.borrow_mut().tun_in_flight = true;
        let service = self.service.clone();
        self.spawn_job(
            move || service.set_tun_enabled(enabled),
            move |ctrl, result| {
                ctrl.home.borrow_mut().tun_in_flight = false;
                if let Err(err) = result {
                    ctrl.show_error("设置失败", &err);
                }
                ctrl.refresh_home();
            },
        );
    }
}

fn apply_exit_ip(win: &super::AppWindow, info: &network::NetworkInfo, ipv6: bool) {
    let primary = info
        .ipv4
        .as_deref()
        .or(if ipv6 { info.ipv6.as_deref() } else { None })
        .unwrap_or("不可用");
    let secondary = if ipv6 && info.ipv4.is_some() {
        info.ipv6.as_deref().unwrap_or("")
    } else {
        ""
    };
    win.set_home_exit_ip(primary.into());
    win.set_home_exit_ipv6(secondary.into());
}

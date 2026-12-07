use super::*;
use aerobox_for_linux::net::session::NetworkState;
use aerobox_for_linux::traffic::{Counters, RateMeter};
use std::time::Instant;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ExitIpKey {
    generation: Option<u64>,
    subscription: String,
    node: Option<String>,
    mode: String,
    ipv6: bool,
}

pub(super) struct Dashboard {
    modes: Vec<(&'static str, gtk::ToggleButton)>,
    switches: Vec<(bool, gtk::Switch)>,
    syncing: Rc<Cell<bool>>,
    running: Cell<bool>,
    network_state: Cell<NetworkState>,
    exit_key: RefCell<ExitIpKey>,
    download: gtk::Label,
    upload: gtk::Label,
    download_unit: gtk::Label,
    upload_unit: gtk::Label,
    download_total: gtk::Label,
    upload_total: gtk::Label,
    connections: gtk::Label,
    uptime: gtk::Label,
    memory: gtk::Label,
    node_title: gtk::Label,
    exit_ip: gtk::Label,
    exit_ipv6: gtk::Label,
    network: gtk::Button,
    rates: RefCell<RateMeter>,
    pending: Cell<bool>,
    memory_at: Cell<Option<Instant>>,
}

impl Ui {
    pub(super) fn home(self: &Rc<Self>) {
        self.body.add_css_class("home-page");
        self.body.set_spacing(16);
        // The start button is an overlay, not a toolbar. Reserve room for it
        // inside the scrolling content so it never carves a blank strip off
        // the page; the card list simply ends above the button when scrolled
        // to the bottom.
        self.body.set_margin_bottom(96);
        let state = self.service.home_state();
        let status = self.service.status();
        let syncing = Rc::new(Cell::new(false));

        let toggle = floating_button(
            if status.running {
                "aerobox-stop-symbolic"
            } else {
                "aerobox-start-symbolic"
            },
            if status.running { "停止" } else { "启动" },
        );
        toggle.set_widget_name("home-start");
        toggle.add_css_class("home-connect");
        toggle.remove_css_class("secondary-action");
        toggle.add_css_class("suggested-action");
        toggle.set_halign(gtk::Align::End);
        toggle.set_valign(gtk::Align::End);
        toggle.set_margin_end(24);
        toggle.set_margin_bottom(24);
        if status.running {
            toggle.add_css_class("home-running");
        }
        toggle.set_sensitive(status.running || (self.jobs.get() == 0 && state.can_start));
        let weak = Rc::downgrade(self);
        toggle.connect_clicked(move |button| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let running = ui.service.status().running;
            if ui.jobs.get() > 0 && !running {
                return;
            }
            let busy = if running {
                "停止中…"
            } else {
                "启动中…"
            };
            let (content, spinner) = busy_content(None);
            button.add_css_class("home-busy");
            button.set_child(Some(&content));
            button.set_sensitive(false);
            button.update_state(&[gtk::accessible::State::Busy(true)]);
            button.update_property(&[gtk::accessible::Property::Label(busy)]);
            button.set_tooltip_text(Some(busy));
            let weak_button = button.downgrade();
            ui.task_result(
                move |s| {
                    if running {
                        s.stop()?;
                    } else {
                        if s.settings().tun_enabled {
                            s.set_tun_enabled(true)?;
                        }
                        s.start()?;
                    }
                    Ok(())
                },
                move |ui, result| {
                    spinner.stop();
                    if let Some(button) = weak_button.upgrade() {
                        button.remove_css_class("home-busy");
                        let status = ui.service.status();
                        let can_start = ui.service.home_state().can_start;
                        sync_home_action(&button, status.running, status.running || can_start);
                    }
                    ui.refresh(Page::Home);
                    if let Err(e) = result {
                        ui.error("操作失败", format!("{e:#}"));
                    }
                },
            );
            ui.refresh(Page::Home);
        });
        self.floating
            .add_overlay(&layout::floating_action(&self.body, &toggle));
        self.home_action.replace(Some(toggle));

        let top = flow(1, 2);
        let top_layout = layout::responsive_grid(&top, 290, 16, 2, false);
        top.set_vexpand(false);
        top.add_css_class("home-top");
        let network = gtk::Button::new();
        network.add_css_class("surface-card");
        network.add_css_class("home-network");
        network.set_widget_name("exit-ip");
        network.set_tooltip_text(Some("点击检测出口 IP"));
        network.update_property(&[gtk::accessible::Property::Label("检测出口 IP")]);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 8);
        content.set_valign(gtk::Align::Fill);
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        header.set_halign(gtk::Align::Fill);
        header.set_widget_name("exit-ip-title");
        header.append(&gtk::Image::from_icon_name("network-wireless-symbolic"));
        let node_title = label(home_node_title(&state), "section-title");
        node_title.set_hexpand(true);
        node_title.set_xalign(0.0);
        node_title.set_single_line_mode(true);
        node_title.set_width_chars(1);
        node_title.set_ellipsize(gtk::pango::EllipsizeMode::End);
        header.append(&node_title);
        content.append(&header);
        let exit_ip = label("—", "exit-ip");
        exit_ip.set_hexpand(true);
        exit_ip.set_vexpand(true);
        exit_ip.set_xalign(0.0);
        exit_ip.set_justify(gtk::Justification::Left);
        exit_ip.set_wrap(true);
        exit_ip.set_wrap_mode(gtk::pango::WrapMode::Char);
        exit_ip.set_width_chars(1);
        exit_ip.set_max_width_chars(39);
        // Chinese status text can be taller than a numeric address with the
        // runner's fallback font. Reserve both line metrics before the first
        // reading so starting a probe cannot resize the card at another scale.
        let ip_slot = gtk::Stack::new();
        ip_slot.set_hhomogeneous(false);
        ip_slot.set_vhomogeneous(true);
        ip_slot.set_vexpand(true);
        ip_slot.add_named(&exit_ip, Some("reading"));
        let status_metrics = label("点击重新检测", "exit-ip");
        status_metrics.set_xalign(0.0);
        ip_slot.add_named(&status_metrics, Some("status-metrics"));
        ip_slot.set_visible_child_name("reading");
        content.append(&ip_slot);
        let exit_ipv6 = label("", "exit-ip-secondary muted");
        exit_ipv6.set_xalign(0.0);
        exit_ipv6.set_justify(gtk::Justification::Left);
        exit_ipv6.set_wrap(true);
        exit_ipv6.set_wrap_mode(gtk::pango::WrapMode::Char);
        exit_ipv6.set_width_chars(1);
        exit_ipv6.set_max_width_chars(39);
        exit_ipv6.set_visible(false);
        content.append(&exit_ipv6);
        network.set_child(Some(&content));
        top.insert(&network, -1);

        let speeds = gtk::Box::new(gtk::Orientation::Horizontal, 14);
        speeds.set_homogeneous(true);
        let (down, download, download_unit, download_total) =
            speed_card("go-down-symbolic", "下载", "download");
        let (up, upload, upload_unit, upload_total) =
            speed_card("go-up-symbolic", "上传", "upload");
        speeds.append(&up);
        speeds.append(&down);
        top.insert(&speeds, -1);
        self.body.append(&top_layout);

        let controls = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let control_grid = flow(1, 2);
        let controls_layout = layout::responsive_grid(&control_grid, 290, 16, 2, false);
        let mode_row = card(gtk::Orientation::Vertical, 12);
        mode_row.add_css_class("home-mode");
        let mode_header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let title = label("出站模式", "section-title");
        title.set_hexpand(true);
        mode_header.append(&title);
        let mode_spinner = gtk::Spinner::new();
        mode_spinner.set_size_request(18, 18);
        mode_spinner.set_opacity(0.0);
        mode_header.append(&mode_spinner);
        mode_row.append(&mode_header);
        let modes = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        modes.set_homogeneous(true);
        modes.add_css_class("mode-selector");
        let mut first: Option<gtk::ToggleButton> = None;
        let mut mode_buttons = Vec::new();
        for (title, value) in [("规则", "rule"), ("全局", "global")] {
            let button = gtk::ToggleButton::with_label(title);
            if let Some(first) = &first {
                button.set_group(Some(first));
            } else {
                first = Some(button.clone());
            }
            button.set_active(state.settings.routing_mode == value);
            let weak = Rc::downgrade(self);
            let syncing = syncing.clone();
            let spinner = mode_spinner.clone();
            button.connect_toggled(move |button| {
                if syncing.get() || !button.is_active() {
                    return;
                }
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                if ui.jobs.get() > 0 {
                    let active = ui.service.settings().routing_mode;
                    syncing.set(true);
                    if let Some(dashboard) = ui.dashboard.borrow().as_ref() {
                        for (mode, toggle) in &dashboard.modes {
                            toggle.set_active(*mode == active);
                        }
                    }
                    syncing.set(false);
                    return;
                }
                spinner.set_opacity(1.0);
                spinner.start();
                let spinner = spinner.clone();
                ui.task_result(
                    move |s| s.set_routing_mode(value),
                    move |ui, result| {
                        spinner.stop();
                        spinner.set_opacity(0.0);
                        ui.refresh(Page::Home);
                        if let Err(e) = result {
                            ui.error("切换失败", format!("{e:#}"));
                        }
                    },
                );
                ui.refresh(Page::Home);
            });
            modes.append(&button);
            mode_buttons.push((value, button));
        }
        mode_row.append(&modes);
        control_grid.insert(&mode_row, -1);

        let switches = card(gtk::Orientation::Vertical, 0);
        switches.add_css_class("home-takeover");
        let mut switch_controls = Vec::new();
        for (title, system, active, icon) in [
            (
                "系统代理",
                true,
                if status.running {
                    status.proxy
                } else {
                    state.settings.system_proxy
                },
                "network-workgroup-symbolic",
            ),
            (
                "虚拟网卡",
                false,
                state.settings.tun_enabled,
                "network-wired-symbolic",
            ),
        ] {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            row.add_css_class("home-switch");
            let image = gtk::Image::from_icon_name(icon);
            image.add_css_class("muted");
            row.append(&image);
            let name = label(title, "section-title");
            name.set_hexpand(true);
            row.append(&name);
            let switch = gtk::Switch::new();
            switch.set_valign(gtk::Align::Center);
            switch.set_active(active);
            switch.set_widget_name(if system { "system-proxy" } else { "tun" });
            switch.update_property(&[gtk::accessible::Property::Label(title)]);
            let weak = Rc::downgrade(self);
            let syncing = syncing.clone();
            switch.connect_state_set(move |switch, enabled| {
                if syncing.get() {
                    return glib::Propagation::Proceed;
                }
                if let Some(ui) = weak.upgrade() {
                    if ui.jobs.get() > 0 {
                        syncing.set(true);
                        switch.set_active(switch.state());
                        syncing.set(false);
                        return glib::Propagation::Stop;
                    }
                    ui.task_result(
                        move |s| {
                            if system {
                                s.set_system_proxy_enabled(enabled)
                            } else {
                                s.set_tun_enabled(enabled)
                            }
                        },
                        |ui, result| {
                            ui.refresh(Page::Home);
                            if let Err(e) = result {
                                ui.error("设置失败", format!("{e:#}"));
                            }
                        },
                    );
                    ui.refresh(Page::Home);
                }
                glib::Propagation::Stop
            });
            row.append(&switch);
            switches.append(&row);
            switch_controls.push((system, switch));
        }
        control_grid.insert(&switches, -1);
        controls.append(&controls_layout);
        self.body.append(&controls);

        let stats = flow(1, 3);
        // Three equal cards only while they stay readable; narrow windows drop
        // to two or one instead of squeezing the labels.
        let stats_layout = layout::responsive_grid(&stats, 200, 16, 3, false);
        stats.add_css_class("home-stats");
        let (connection_box, connections) = stat("network-workgroup-symbolic", "连接数", "—");
        let (uptime_box, uptime) = stat(
            "preferences-system-time-symbolic",
            "运行时间",
            &duration(status.uptime),
        );
        let (memory_box, memory) = stat("computer-symbolic", "内存占用", "—");
        stats.insert(&connection_box, -1);
        stats.insert(&uptime_box, -1);
        stats.insert(&memory_box, -1);
        self.body.append(&stats_layout);

        let dashboard = Rc::new(Dashboard {
            modes: mode_buttons,
            switches: switch_controls,
            syncing,
            running: Cell::new(status.running),
            network_state: Cell::new(NetworkState::Stopped),
            exit_key: RefCell::new(self.detect_key()),
            download,
            upload,
            download_unit,
            upload_unit,
            download_total,
            upload_total,
            connections,
            uptime,
            memory,
            node_title,
            exit_ip,
            exit_ipv6,
            network: network.clone(),
            rates: RefCell::new(RateMeter::default()),
            pending: Cell::new(false),
            memory_at: Cell::new(None),
        });
        let weak = Rc::downgrade(self);
        let weak_dashboard = Rc::downgrade(&dashboard);
        network.connect_clicked(move |_| {
            if let (Some(ui), Some(dashboard)) = (weak.upgrade(), weak_dashboard.upgrade()) {
                dashboard.detect(&ui, ui.detect_key());
            }
        });
        dashboard.tick(self);
        self.dashboard.replace(Some(dashboard.clone()));
        let key = self.detect_key();
        if matches!(
            status.network_state,
            NetworkState::WaitingForNetwork | NetworkState::Reconnecting
        ) {
            dashboard.refresh_network_state(self, status.network_state);
        } else if self.detecting.borrow().as_ref() == Some(&key) {
            dashboard.show_detecting();
            if let Some((_, info)) = self
                .last_detected
                .borrow()
                .as_ref()
                .filter(|(saved, _)| saved == &key)
            {
                dashboard.show_info(info);
            }
        } else if let Some((_, info)) = self
            .last_detected
            .borrow()
            .as_ref()
            .filter(|(cached, _)| cached == &key)
        {
            dashboard.show_info(info);
        } else if state.settings.auto_detect_ip {
            dashboard.detect(self, key);
        }
    }
}

impl Ui {
    fn detect_key(&self) -> ExitIpKey {
        let state = self.service.home_state();
        let status = self.service.status();
        let node = state.selected_node;
        ExitIpKey {
            generation: status.generation,
            subscription: state.settings.active_subscription,
            node,
            mode: state.settings.routing_mode,
            ipv6: state.settings.ipv6,
        }
    }
}

#[cfg(feature = "ui-smoke")]
pub(super) fn smoke_cards(ui: &Rc<Ui>) -> Result<()> {
    let cards = descendants(&ui.body)
        .into_iter()
        .filter(|widget| {
            matches!(
                widget.widget_name().as_str(),
                "exit-ip" | "upload" | "download"
            )
        })
        .map(|widget| widget.compute_bounds(&ui.body).context("首页卡片没有位置"))
        .collect::<Result<Vec<_>>>()?;
    anyhow::ensure!(cards.len() == 3, "首页缺少出口 IP 或流量卡片");
    anyhow::ensure!(
        cards.iter().all(
            |bounds| bounds.height() > 0.0 && (bounds.height() - cards[0].height()).abs() < 1.0
        ),
        "出口 IP、上传、下载卡片高度不一致"
    );
    anyhow::ensure!(
        cards.iter().all(|bounds| bounds.x() >= -1.0
            && bounds.x() + bounds.width() <= ui.body.width() as f32 + 1.0)
            && cards[1].x() < cards[2].x(),
        "首页卡片被裁切或上传、下载顺序错误"
    );
    let dashboard = ui.dashboard.borrow().clone().context("缺少首页")?;
    let action = ui.home_action.borrow().clone().context("缺少启动按钮")?;
    anyhow::ensure!(
        !descendants(&action)
            .iter()
            .any(|widget| widget.is::<gtk::Label>())
            && action.has_css_class("suggested-action")
            && !action.has_css_class("secondary-action"),
        "启动按钮的图标或主操作样式不正确"
    );
    let icon = descendants(&action)
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Image>().ok())
        .context("启动按钮没有图标")?;
    anyhow::ensure!(
        !icon.has_css_class("dim-label") && icon.opacity() == 1.0,
        "启动按钮图标被淡化"
    );
    ensure_home_action_state(&action, &icon, false)?;
    let font_px = action
        .pango_context()
        .font_description()
        .map(|font| {
            font.size() as f32 / gtk::pango::SCALE as f32
                * if font.is_size_absolute() {
                    1.0
                } else {
                    96.0 / 72.0
                }
        })
        .unwrap_or(14.7);
    anyhow::ensure!(
        action.height() >= 56
            && (action.height() as f32 - (font_px * 4.0).max(56.0)).abs() <= 2.0
            && (action.width() - action.height()).abs() <= 1,
        "启动按钮尺寸或字号缩放不正确: {}x{}, font={font_px}",
        action.width(),
        action.height()
    );
    let title = descendants(&dashboard.network)
        .into_iter()
        .find(|widget| widget.widget_name() == "exit-ip-title")
        .context("缺少当前节点标题")?;
    let title_bounds = title
        .compute_bounds(&dashboard.network)
        .context("当前节点标题没有位置")?;
    let ip_bounds = dashboard
        .exit_ip
        .compute_bounds(&dashboard.network)
        .context("出口 IP 没有位置")?;
    anyhow::ensure!(
        (title_bounds.x() - ip_bounds.x()).abs() <= 2.0
            && dashboard.node_title.xalign() == 0.0
            && dashboard.node_title.text() == home_node_title(&ui.service.home_state()),
        "首页节点标题未左对齐或未显示当前节点"
    );
    let text = dashboard.exit_ip.layout().pixel_size();
    let (text_x, _) = dashboard.exit_ip.layout_offsets();
    let (_, logical) = dashboard.exit_ip.layout().pixel_extents();
    anyhow::ensure!(
        (text_x + logical.x()).abs() <= 2 && dashboard.exit_ipv6.xalign() == 0.0,
        "出口 IP 未左对齐: offset={text_x}, logical=({}, {}), width={}",
        logical.x(),
        logical.width(),
        dashboard.exit_ip.width()
    );
    anyhow::ensure!(
        text.0 <= dashboard.exit_ip.width() && text.1 <= dashboard.exit_ip.height(),
        "出口 IP 内容被裁切"
    );
    Ok(())
}

#[cfg(feature = "ui-smoke")]
fn ensure_home_action_state(action: &gtk::Button, icon: &gtk::Image, running: bool) -> Result<()> {
    let color = icon.color();
    anyhow::ensure!(
        action.has_css_class("suggested-action")
            && !action.has_css_class("destructive-action")
            && action.has_css_class("home-running") == running,
        "启动按钮运行状态样式不正确"
    );
    if running {
        anyhow::ensure!(
            color.red() > 0.95 && color.green() < 0.85 && color.blue() < 0.85,
            "运行中图标不是浅红色: {color:?}"
        );
    } else {
        anyhow::ensure!(
            color.red() > 0.99 && color.green() > 0.99 && color.blue() > 0.99,
            "未运行图标不是白色: {color:?}"
        );
    }
    Ok(())
}

#[cfg(feature = "ui-smoke")]
pub(super) fn smoke_home_action_theme(ui: &Rc<Ui>, dark: bool) -> Result<()> {
    let action = ui.home_action.borrow().clone().context("缺少启动按钮")?;
    // GTK exposes the widget foreground, not the resolved CSS
    // background. A class assertion here ties the button to the stylesheet;
    // the paired home-dark.png / home.png screenshots are the visual check of
    // the surface itself.
    anyhow::ensure!(
        action.has_css_class("home-connect"),
        "启动按钮缺少主题跟随样式"
    );
    anyhow::ensure!(
        ui.window.has_css_class("dark") == dark,
        "启动按钮主题检查与当前主题不一致"
    );
    let icon = descendants(&action)
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Image>().ok())
        .context("启动按钮没有图标")?;
    ensure_home_action_state(&action, &icon, false)?;
    Ok(())
}

#[cfg(feature = "ui-smoke")]
pub(super) async fn smoke_controls(ui: &Rc<Ui>) -> Result<()> {
    let dashboard = ui.dashboard.borrow().clone().context("缺少首页")?;
    let content = ui.body.first_child().context("首页没有内容")?;
    let scroll = ui.scroll.vadjustment().value();
    anyhow::ensure!(dashboard.modes.len() == 2, "出站模式应只有规则与全局");
    for mode in ["global", "rule"] {
        let button = dashboard
            .modes
            .iter()
            .find(|(value, _)| *value == mode)
            .unwrap()
            .1
            .clone();
        let label = button.label();
        button.emit_clicked();
        anyhow::ensure!(
            descendants(&ui.body).iter().all(|widget| {
                widget.downcast_ref::<gtk::Label>().is_none_or(|label| {
                    !matches!(label.text().as_str(), "出站模式" | "系统代理" | "虚拟网卡")
                        || label.is_sensitive()
                })
            }) && dashboard.modes.iter().all(|(_, b)| b.is_sensitive())
                && dashboard.switches.iter().all(|(_, s)| s.is_sensitive())
                && ui
                    .home_action
                    .borrow()
                    .as_ref()
                    .is_some_and(|b| b.is_sensitive()),
            "切换模式使无关控件或启动按钮变灰闪烁"
        );
        let started = Instant::now();
        while ui.jobs.get() > 0 {
            anyhow::ensure!(started.elapsed() < Duration::from_secs(5), "切换模式未完成");
            glib::timeout_future(Duration::from_millis(16)).await;
        }
        anyhow::ensure!(
            ui.service.settings().routing_mode == mode
                && button.is_active()
                && button.label() == label
                && ui
                    .dashboard
                    .borrow()
                    .as_ref()
                    .is_some_and(|current| Rc::ptr_eq(current, &dashboard))
                && ui.body.first_child().as_ref() == Some(&content)
                && ui.scroll.vadjustment().value() == scroll,
            "切换模式重建了首页、改变了布局或未完成切换"
        );
        button.emit_clicked();
        anyhow::ensure!(ui.jobs.get() == 0, "点击当前模式重复发起切换");
    }
    for (system, switch) in &dashboard.switches {
        // Headless UI checks never invoke the desktop authentication agent.
        if !system && !ui.service.tun_available()? {
            continue;
        }
        let original = switch.is_active();
        for active in [!original, original] {
            switch.set_active(active);
            let started = Instant::now();
            while ui.jobs.get() > 0 {
                anyhow::ensure!(
                    started.elapsed() < Duration::from_secs(5),
                    "更新首页开关未完成"
                );
                glib::timeout_future(Duration::from_millis(16)).await;
            }
            let settings = ui.service.settings();
            let saved = if *system {
                settings.system_proxy
            } else {
                settings.tun_enabled
            };
            anyhow::ensure!(
                saved == active
                    && switch.state() == active
                    && switch.is_active() == active
                    && ui.body.first_child().as_ref() == Some(&content),
                "更新首页开关后状态错误或页面被重建"
            );
        }
    }
    // A selection can finish after the user has already returned home.
    // Neither switching a stopped subscription nor a hot node switch changes
    // the runtime generation; the dashboard must still invalidate the old IP.
    let state = ui.service.snapshot();
    let active = state
        .subscriptions
        .iter()
        .find(|sub| sub.id == state.settings.active_subscription)
        .context("缺少当前订阅")?;
    let original = active.selected_node.as_deref().context("缺少选中节点")?;
    let alternate = model::selectable_nodes(&active.nodes)
        .filter_map(|node| node["tag"].as_str())
        .find(|tag| *tag != original)
        .context("缺少备用节点")?;
    let other = state
        .subscriptions
        .iter()
        .find(|sub| sub.id != active.id)
        .context("缺少备用订阅")?;
    let generation = ui.service.status().generation;
    let reading = network::NetworkInfo {
        ipv4: Some("192.0.2.10".into()),
        ..Default::default()
    };
    for subscription in [false, true] {
        dashboard.show_info(&reading);
        if subscription {
            ui.service.select_subscription(&other.id)?;
        } else {
            ui.service.select_subscription_node(&active.id, alternate)?;
        }
        dashboard.tick(ui);
        anyhow::ensure!(
            ui.service.status().generation == generation
                && *dashboard.exit_key.borrow() == ui.detect_key()
                && dashboard.node_title.text() == home_node_title(&ui.service.home_state())
                && dashboard.exit_ip.text() == "—"
                && dashboard.network.is_sensitive()
                && ui.body.first_child().as_ref() == Some(&content),
            "切换节点或订阅后首页未更新节点名称/出口 IP，或重建了页面"
        );
        ui.service.select_subscription_node(&active.id, original)?;
        dashboard.tick(ui);
    }
    let ipv6_reading = network::NetworkInfo {
        ipv6: Some("2001:db8::10".into()),
        ..Default::default()
    };
    for enabled in [!state.settings.ipv6, state.settings.ipv6] {
        ui.service.update(|state| {
            state.settings.ipv6 = enabled;
            Ok(())
        })?;
        dashboard.tick(ui);
        dashboard.show_info(&ipv6_reading);
        anyhow::ensure!(
            dashboard.exit_ip.text() == if enabled { "2001:db8::10" } else { "不可用" },
            "首页仍使用旧的 IPv6 设置"
        );
    }
    dashboard.exit_ip.set_text("—");
    // The running state keeps the same blue floating button and uses a light
    // red stop icon, so assert both branches before restoring the real class.
    let action = ui.home_action.borrow().clone().context("缺少启动按钮")?;
    let icon = descendants(&action)
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Image>().ok())
        .context("启动按钮没有图标")?;
    action.add_css_class("home-running");
    ensure_home_action_state(&action, &icon, true)?;
    action.remove_css_class("home-running");
    ensure_home_action_state(&action, &icon, false)?;
    Ok(())
}

/// The smoke harness never starts a real kernel, so no screenshot shows the
/// running action on its own. Mirror exactly what `Dashboard::refresh` does
/// for a running status, capture it, then restore the idle presentation.
#[cfg(feature = "ui-smoke")]
pub(super) async fn smoke_running_action(ui: &Rc<Ui>, path: &Path) -> Result<()> {
    anyhow::ensure!(ui.page.get() == Page::Home, "运行态截图不在首页");
    let action = ui.home_action.borrow().clone().context("缺少启动按钮")?;
    let icon = descendants(&action)
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Image>().ok())
        .context("启动按钮没有图标")?;
    ensure_home_action_state(&action, &icon, false)?;
    action.set_icon_name("aerobox-stop-symbolic");
    action.add_css_class("home-running");
    ensure_home_action_state(&action, &icon, true)?;
    super::smoke::screenshot(&ui.window, path).await?;
    action.set_icon_name("aerobox-start-symbolic");
    action.remove_css_class("home-running");
    ensure_home_action_state(&action, &icon, false)
}

#[cfg(feature = "ui-smoke")]
pub(super) async fn smoke_ip_cache(ui: &Rc<Ui>) -> Result<()> {
    let before = ui.detect_count.get();
    let ipv6 = ui.service.settings().ipv6;
    ui.service.update(|state| {
        state.settings.auto_detect_ip = true;
        Ok(())
    })?;
    // Seed a known reading so this check never depends on a public IP service.
    ui.last_detected.replace(Some((
        ui.detect_key(),
        network::NetworkInfo {
            ipv4: Some("192.0.2.10".into()),
            ipv6: Some("2001:db8:abcd:1234:5678:9abc:def0:1234".into()),
        },
    )));
    ui.navigate(Page::Home);
    let dashboard = ui.dashboard.borrow().clone().context("缺少首页")?;
    anyhow::ensure!(
        dashboard.exit_ip.text() == "192.0.2.10" && ui.detect_count.get() == before,
        "返回首页时未优先显示缓存的 IPv4"
    );
    anyhow::ensure!(
        dashboard.exit_ipv6.is_visible() == ipv6,
        "IPv6 出口显示不符合设置"
    );
    if ipv6 {
        anyhow::ensure!(
            dashboard.exit_ipv6.text() == "2001:db8:abcd:1234:5678:9abc:def0:1234",
            "IPv6 出口未显示"
        );
        let directory = ui.smoke_dir.borrow().clone().context("缺少截图目录")?;
        super::smoke::screenshot(&ui.window, &directory.join("home-ip-before.png")).await?;
        let height = dashboard.network.height();
        let reading = network::NetworkInfo {
            ipv4: Some("192.0.2.10".into()),
            ipv6: Some(dashboard.exit_ipv6.text().into()),
        };
        dashboard.show_detecting();
        for partial in [false, true] {
            if partial {
                dashboard.show_info(&network::NetworkInfo {
                    ipv4: reading.ipv4.clone(),
                    ..Default::default()
                });
            }
            let name = if partial {
                "home-ip-partial.png"
            } else {
                "home-ip-busy.png"
            };
            super::smoke::screenshot(&ui.window, &directory.join(name)).await?;
            anyhow::ensure!(
                dashboard.network.height() == height,
                "出口卡片高度变化（partial={partial}）：{height} → {}，主行={}，IPv6 行={}",
                dashboard.network.height(),
                dashboard.exit_ip.height(),
                dashboard.exit_ipv6.height()
            );
            anyhow::ensure!(
                dashboard.exit_ipv6.opacity() == 0.0,
                "出口重新检测时仍显示旧 IPv6（partial={partial}）"
            );
        }
        dashboard.network.set_sensitive(true);
        dashboard.show_info(&reading);
    }
    let info = network::NetworkInfo {
        ipv6: Some("2001:db8:abcd:1234:5678:9abc:def0:1234".into()),
        ..Default::default()
    };
    dashboard.show_info(&info);
    anyhow::ensure!(
        dashboard.exit_ip.text() == info.ipv6.as_deref().filter(|_| ipv6).unwrap_or("不可用"),
        "出口 IP 未按 IPv6 开关回退显示"
    );
    glib::timeout_future(Duration::from_millis(100)).await;
    smoke_cards(ui)?;
    let bounds = dashboard
        .network
        .compute_bounds(&ui.window)
        .context("出口 IP 卡片没有位置")?;
    let hit = ui
        .window
        .pick(
            f64::from(bounds.x() + bounds.width() / 2.0),
            f64::from(bounds.y() + bounds.height() / 2.0),
            gtk::PickFlags::DEFAULT,
        )
        .context("出口 IP 卡片无法点击")?;
    anyhow::ensure!(
        dashboard.network.is_mapped()
            && dashboard.network.is_sensitive()
            && dashboard.network.is_focusable()
            && (hit == *dashboard.network.upcast_ref::<gtk::Widget>()
                || hit.is_ancestor(&dashboard.network)),
        "出口 IP 卡片无法整卡操作"
    );
    dashboard.network.emit_clicked();
    anyhow::ensure!(
        ui.detect_count.get() == before + 1
            && !dashboard.network.is_sensitive()
            && dashboard.exit_ip.text() == "检测中…",
        "点击出口 IP 卡片未重新检测"
    );
    dashboard.network.emit_clicked();
    anyhow::ensure!(
        ui.detect_count.get() == before + 1,
        "重复点击发起了重复检测"
    );
    ui.navigate(Page::Connections);
    ui.navigate(Page::Home);
    anyhow::ensure!(ui.detect_count.get() == before + 1, "返回首页重复发起检测");
    ui.navigate(Page::Connections);
    ui.service.update(|state| {
        state.settings.ipv6 = !ipv6;
        Ok(())
    })?;
    ui.navigate(Page::Home);
    anyhow::ensure!(ui.detect_count.get() == before + 2, "IPv6 改变后未重新检测");
    ui.navigate(Page::Connections);
    ui.navigate(Page::Home);
    let dashboard = ui.dashboard.borrow().clone().context("缺少首页")?;
    anyhow::ensure!(
        ui.detect_count.get() == before + 2 && !dashboard.network.is_sensitive(),
        "切换页面后没有复用正在进行的检测"
    );
    ui.navigate(Page::Connections);
    ui.service.update(|state| {
        state.settings.auto_detect_ip = false;
        state.settings.ipv6 = ipv6;
        Ok(())
    })?;
    // The following narrow-window checks exercise a full-length IPv6 address.
    ui.last_detected.replace(Some((ui.detect_key(), info)));
    // Leave the dashboard showing so the next loop iteration captures the dark
    // home page with the floating action, which only exists while this page
    // is open.
    ui.navigate(Page::Home);
    Ok(())
}

impl Dashboard {
    pub(super) fn refresh_network_state(&self, ui: &Rc<Ui>, state: NetworkState) {
        let previous = self.network_state.replace(state);
        if previous == state {
            return;
        }
        if let Some(message) = network_wait_message(state) {
            ui.detect_count.set(ui.detect_count.get() + 1);
            ui.detecting.take();
            ui.last_detected.take();
            self.unavailable(message);
            self.exit_ip.set_text(message);
            self.exit_ipv6.set_opacity(0.0);
            self.network.set_sensitive(false);
            self.network
                .set_tooltip_text(Some("网络可用后会自动恢复连接，仍可点击停止断开"));
            self.network
                .update_property(&[gtk::accessible::Property::Label(message)]);
        } else if network_wait_message(previous).is_some() {
            self.network.set_sensitive(true);
            self.exit_ip.set_text("—");
            self.exit_ipv6.set_visible(false);
            if ui.service.settings().auto_detect_ip {
                self.detect(ui, ui.detect_key());
            }
        }
    }

    pub(super) fn refresh(self: &Rc<Self>, ui: &Rc<Ui>) {
        let state = ui.service.home_state();
        let status = ui.service.status();
        self.node_title.set_text(home_node_title(&state));
        self.refresh_network_state(ui, status.network_state);
        if self.running.replace(status.running) != status.running
            && let Some(button) = ui.home_action.borrow().as_ref()
        {
            // A running child can be stopped while startup waits for rules or API readiness.
            button.remove_css_class("home-busy");
            sync_home_action(button, status.running, status.running);
        }
        if ui.jobs.get() > 0 {
            return;
        }
        if let Some(button) = ui.home_action.borrow().as_ref() {
            button.set_sensitive(status.running || state.can_start);
        }
        self.syncing.set(true);
        for (value, button) in &self.modes {
            button.set_active(*value == state.settings.routing_mode);
        }
        for (system, switch) in &self.switches {
            let active = if *system {
                if status.running {
                    status.proxy
                } else {
                    state.settings.system_proxy
                }
            } else {
                state.settings.tun_enabled
            };
            switch.set_state(active);
            switch.set_active(active);
        }
        self.syncing.set(false);
        let key = ui.detect_key();
        let before = self.exit_key.replace(key.clone());
        if before.generation != key.generation {
            self.unavailable("");
        }
        if before != key && network_wait_message(status.network_state).is_none() {
            if state.settings.auto_detect_ip {
                self.detect(ui, key);
            } else {
                self.exit_ip.set_text("—");
                self.exit_ipv6.set_visible(false);
                self.network.set_sensitive(true);
                self.network.set_tooltip_text(Some("点击检测出口 IP"));
                self.network
                    .update_property(&[gtk::accessible::Property::Label("检测出口 IP")]);
            }
        }
    }

    pub(super) fn tick(self: &Rc<Self>, ui: &Rc<Ui>) {
        let status = ui.service.status();
        self.refresh_network_state(ui, status.network_state);
        if ui.jobs.get() == 0 && *self.exit_key.borrow() != ui.detect_key() {
            self.refresh(ui);
        }
        if let Some(button) = ui.home_action.borrow().as_ref()
            && ui.jobs.get() == 0
        {
            button.set_sensitive(status.running || ui.service.home_state().can_start);
        }
        self.uptime.set_text(&duration(status.uptime));
        let memory_due = self
            .memory_at
            .get()
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(2));
        if (!status.running && !memory_due) || self.pending.replace(true) {
            return;
        }
        if memory_due {
            self.memory_at.set(Some(Instant::now()));
        }
        let saved_mode = ui.service.settings().routing_mode;
        let service = ui.service.clone();
        let weak = Rc::downgrade(self);
        let weak_ui = Rc::downgrade(ui);
        glib::spawn_future_local(async move {
            let sample = service.dashboard_sample(memory_due).await;
            let (Some(dashboard), Some(ui)) = (weak.upgrade(), weak_ui.upgrade()) else {
                return;
            };
            dashboard.pending.set(false);
            let sample = match sample {
                Ok(sample) => sample,
                Err(error) => {
                    dashboard.unavailable(&format!("{error:#}"));
                    return;
                }
            };
            if sample.generation != status.generation
                || ui.service.status().generation != status.generation
            {
                return;
            }
            if ui.jobs.get() == 0 && ui.service.settings().routing_mode == saved_mode {
                dashboard.syncing.set(true);
                for (value, button) in &dashboard.modes {
                    if *value == sample.mode {
                        button.set_active(true);
                    }
                }
                dashboard.syncing.set(false);
            }
            if let Some(memory) = sample.memory {
                dashboard
                    .memory
                    .set_text(&memory.total_bytes.map(bytes).unwrap_or_else(|| "—".into()));
                dashboard.memory.set_tooltip_text(Some(&format!(
                    "AeroBox 整体内存（{}）",
                    memory.basis.label()
                )));
            }
            if let Some(result) = sample.traffic {
                match result {
                    Ok(counters) => dashboard.update(sample.at, counters),
                    Err(error) => dashboard.unavailable(&format!("{error:#}")),
                }
            }
        });
    }

    fn show_info(&self, info: &aerobox_for_linux::network::NetworkInfo) {
        let ip = info
            .ipv4
            .as_deref()
            .or_else(|| info.ipv6.as_deref().filter(|_| self.exit_key.borrow().ipv6))
            .unwrap_or("不可用");
        self.exit_ip.set_text(ip);
        let secondary = info
            .ipv6
            .as_deref()
            .filter(|_| self.exit_key.borrow().ipv6 && info.ipv4.is_some());
        if secondary.is_some() || self.network.is_sensitive() {
            self.exit_ipv6.set_text(secondary.unwrap_or(""));
            self.exit_ipv6.set_visible(secondary.is_some());
        }
        // IPv4 can arrive before IPv6. Keep the old row's geometry (but not
        // its stale address) until this probe completes or supplies IPv6.
        self.exit_ipv6
            .set_opacity(if secondary.is_some() { 1.0 } else { 0.0 });
        self.network.set_tooltip_text(Some("点击检测出口 IP"));
        self.network
            .update_property(&[gtk::accessible::Property::Label(&format!(
                "出口 IP {ip} {}，点击重新检测",
                secondary.unwrap_or("")
            ))]);
    }

    fn show_detecting(&self) {
        self.network.set_sensitive(false);
        self.exit_ip.set_text("检测中…");
        // Preserve the allocated IPv6 row while refreshing the route. Hiding
        // it collapses the IP/traffic cards and shifts every row below them.
        self.exit_ipv6.set_opacity(0.0);
        self.network.set_tooltip_text(None);
        self.network
            .update_property(&[gtk::accessible::Property::Label("正在检测出口 IP")]);
    }

    fn detect(&self, ui: &Rc<Ui>, key: ExitIpKey) {
        if network_wait_message(ui.service.status().network_state).is_some() {
            return;
        }
        self.show_detecting();
        if ui.detecting.borrow().as_ref() == Some(&key) {
            return;
        }
        ui.detecting.replace(Some(key.clone()));
        ui.last_detected.take();
        let request = ui.detect_count.get() + 1;
        ui.detect_count.set(request);
        let service = ui.service.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = service.network_info_updates(|info| {
                let _ = tx.send((false, Ok(info.clone())));
            });
            let _ = tx.send((true, result));
        });
        let weak_ui = Rc::downgrade(ui);
        glib::timeout_add_local(Duration::from_millis(100), move || {
            let Some(ui) = weak_ui.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if ui.detect_count.get() != request {
                return glib::ControlFlow::Break;
            }
            let (finished, result) = match rx.try_recv() {
                Ok(v) => v,
                Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                Err(_) => (true, Err(anyhow::anyhow!("检测任务已结束"))),
            };
            if finished {
                ui.detecting.take();
            }
            let dashboard = ui.dashboard.borrow().clone();
            if ui.detect_key() != key {
                ui.detecting.take();
                if let Some(view) = dashboard
                    && !view.network.is_sensitive()
                {
                    view.network.set_sensitive(true);
                    view.exit_ip.set_text("点击重新检测");
                    view.exit_ipv6.set_visible(false);
                    view.network
                        .update_property(&[gtk::accessible::Property::Label("重新检测出口 IP")]);
                }
                return glib::ControlFlow::Break;
            }
            if let Some(view) = &dashboard
                && finished
            {
                view.network.set_sensitive(true);
            }
            match result {
                Ok(info) => {
                    if let Some(view) = dashboard {
                        view.show_info(&info);
                    }
                    ui.last_detected.replace(Some((key.clone(), info)));
                }
                Err(e) => {
                    ui.last_detected.take();
                    if let Some(view) = dashboard {
                        view.exit_ip.set_text("检测失败");
                        view.exit_ipv6.set_visible(false);
                        view.network.set_tooltip_text(Some(&format!("{e:#}")));
                        view.network
                            .update_property(&[gtk::accessible::Property::Label(
                                "出口 IP 检测失败，点击重试",
                            )]);
                    }
                }
            }
            if finished {
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    }
    fn update(&self, at: Instant, counters: Counters) {
        let rates = self.rates.borrow_mut().record(at, counters);
        set_speed(
            &self.download,
            &self.download_unit,
            rates.map(|r| r.download as u64),
        );
        set_speed(
            &self.upload,
            &self.upload_unit,
            rates.map(|r| r.upload as u64),
        );
        self.download_total
            .set_text(&format!("累计 {}", bytes(counters.download)));
        self.upload_total
            .set_text(&format!("累计 {}", bytes(counters.upload)));
        self.connections.set_text(&counters.connections.to_string());
        self.connections.set_tooltip_text(None);
    }
    fn unavailable(&self, error: &str) {
        self.rates.borrow_mut().clear();
        set_speed(&self.download, &self.download_unit, None);
        set_speed(&self.upload, &self.upload_unit, None);
        self.connections.set_text("—");
        self.download_total.set_text("累计 —");
        self.upload_total.set_text("累计 —");
        self.connections
            .set_tooltip_text((!error.is_empty()).then_some(error));
    }
}

fn home_node_title(state: &aerobox_for_linux::engine::HomeState) -> &str {
    state
        .selected_node
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or("未选择节点")
}

fn sync_home_action(button: &gtk::Button, running: bool, sensitive: bool) {
    let icon = if running {
        "aerobox-stop-symbolic"
    } else {
        "aerobox-start-symbolic"
    };
    let title = if running { "停止" } else { "启动" };
    let already_synced = !button.has_css_class("home-busy")
        && button
            .child()
            .and_downcast::<gtk::Image>()
            .and_then(|img| img.icon_name())
            .is_some_and(|name| name == icon);
    button.remove_css_class("home-busy");
    if !already_synced {
        update_action(button, icon, title);
    }
    button.set_sensitive(sensitive);
    if running {
        button.add_css_class("home-running");
    } else {
        button.remove_css_class("home-running");
        button.remove_css_class("secondary-action");
        button.add_css_class("suggested-action");
    }
}

fn network_wait_message(state: NetworkState) -> Option<&'static str> {
    match state {
        NetworkState::WaitingForNetwork => Some("等待网络…"),
        NetworkState::Reconnecting => Some("恢复连接中…"),
        NetworkState::Running | NetworkState::Stopped => None,
    }
}
fn flow(min: u32, max: u32) -> gtk::FlowBox {
    let flow = gtk::FlowBox::new();
    flow.set_selection_mode(gtk::SelectionMode::None);
    flow.set_homogeneous(true);
    flow.set_min_children_per_line(min);
    flow.set_max_children_per_line(max);
    flow.set_column_spacing(14);
    flow.set_row_spacing(14);
    flow.add_css_class("dashboard-grid");
    flow
}
fn speed_card(
    icon: &str,
    title: &str,
    accent: &str,
) -> (gtk::Box, gtk::Label, gtk::Label, gtk::Label) {
    let card = card(gtk::Orientation::Vertical, 6);
    card.add_css_class("speed-card");
    card.set_widget_name(accent);
    let heading = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    heading.add_css_class(accent);
    heading.append(&gtk::Image::from_icon_name(icon));
    heading.append(&label(title, "section-title"));
    card.append(&heading);
    let value = label("—", "speed-value");
    let reading = gtk::Box::new(gtk::Orientation::Horizontal, 5);
    // Centre the reading without letting it absorb spare height: expanding
    // here made these two cards taller than the card beside them.
    reading.set_valign(gtk::Align::Center);
    reading.append(&value);
    let unit = label("B/s", "muted small");
    unit.set_valign(gtk::Align::End);
    unit.set_margin_bottom(5);
    reading.append(&unit);
    card.append(&reading);
    let total = label("累计 —", "muted small");
    total.set_valign(gtk::Align::End);
    total.set_ellipsize(gtk::pango::EllipsizeMode::End);
    card.append(&total);
    (card, value, unit, total)
}
fn set_speed(value: &gtk::Label, unit: &gtk::Label, count: Option<u64>) {
    if let Some(count) = count {
        let formatted = bytes(count);
        let (number, suffix) = formatted.split_once(' ').unwrap_or((&formatted, "B"));
        value.set_text(number);
        unit.set_text(&format!("{suffix}/s"));
    } else {
        value.set_text("—");
        unit.set_text("B/s");
    }
}
fn stat(icon: &str, title: &str, value: &str) -> (gtk::Box, gtk::Label) {
    let box_ = card(gtk::Orientation::Vertical, 16);
    box_.add_css_class("home-stat");
    let heading = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    heading.append(&gtk::Image::from_icon_name(icon));
    heading.append(&label(title, "section-title"));
    box_.append(&heading);
    let value = label(value, "home-stat-value");
    box_.append(&value);
    (box_, value)
}

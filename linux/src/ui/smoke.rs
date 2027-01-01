use super::{AppController, AppWindow, ConnectionItem, FeedbackSlot, RecoveryWindow, Theme};
use aerobox_for_linux::{engine::Service, model};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::ZlibEncoder};
use slint::{
    ComponentHandle, Model, PhysicalSize, Rgb8Pixel, SharedPixelBuffer,
    platform::{
        EventLoopProxy, Platform, WindowAdapter,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};
use std::{
    cell::{Cell, RefCell},
    fs,
    io::Write,
    path::Path,
    rc::Rc,
    sync::{Arc, mpsc},
    time::Duration,
};

type UiEvent = Box<dyn FnOnce() + Send>;

struct SmokeEvents(mpsc::Sender<UiEvent>);

impl EventLoopProxy for SmokeEvents {
    fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
        Ok(())
    }

    fn invoke_from_event_loop(&self, event: UiEvent) -> Result<(), slint::EventLoopError> {
        self.0
            .send(event)
            .map_err(|_| slint::EventLoopError::EventLoopTerminated)
    }
}

struct HeadlessState {
    now: Cell<Duration>,
    events: mpsc::Sender<UiEvent>,
    window: RefCell<Option<Rc<MinimalSoftwareWindow>>>,
    scale: f32,
    size: PhysicalSize,
}

struct HeadlessPlatform(Rc<HeadlessState>);

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let win = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        win.set_size(self.0.size);
        win.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged {
            scale_factor: self.0.scale,
        });
        *self.0.window.borrow_mut() = Some(win.clone());
        Ok(win)
    }

    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(SmokeEvents(self.0.events.clone())))
    }

    fn duration_since_start(&self) -> Duration {
        self.0.now.get()
    }
}

fn check_corners(window: &slint::Window, maximized: bool) -> Result<()> {
    let frame = window.take_snapshot().map_err(|e| anyhow::anyhow!("{e}"))?;
    let pixels = frame.as_slice();
    let width = frame.width() as usize;
    let len = pixels.len();
    let corners = [0, width - 1, len - width, len - 1].map(|i| pixels[i].a);
    let expected = if maximized { 255 } else { 0 };
    ensure!(
        corners == [expected; 4] && pixels[width / 2].a == 255,
        "窗口四角透明度异常，预期 {expected}，实际 {corners:?}"
    );
    Ok(())
}

pub fn run(service: Arc<Service>, output_path: &Path) -> Result<()> {
    let scale: f32 = std::env::var("AEROBOX_TEST_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1.0);
    let logical_w: u32 = std::env::var("AEROBOX_TEST_WIDTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1120);
    let logical_h: u32 = 720;
    let phys_w = ((logical_w as f32) * scale).round() as u32;
    let phys_h = ((logical_h as f32) * scale).round() as u32;

    let (events, queue) = mpsc::channel();
    let platform = Rc::new(HeadlessState {
        now: Cell::default(),
        events,
        window: RefCell::default(),
        scale,
        size: PhysicalSize::new(phys_w, phys_h),
    });
    slint::platform::set_platform(Box::new(HeadlessPlatform(platform.clone())))
        .map_err(|e| anyhow::anyhow!("安装 Slint 无头软件渲染平台失败：{e}"))?;

    // Seed sample local subscription so every page exercises realistic cards.
    let mut sample_sub = model::Subscription {
        name: "示例节点订阅".into(),
        updated: model::now(),
        upload: 128 * 1024 * 1024,
        download: 2 * 1024 * 1024 * 1024,
        total: 10 * 1024 * 1024 * 1024,
        expires: model::now() + 30 * 86_400,
        ..model::Subscription::default()
    };
    sample_sub.nodes = vec![
        serde_json::json!({
            "type": "vless",
            "tag": "东京 · 01 专线",
            "server": "jp.example.com",
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "tls": { "enabled": true, "server_name": "jp.example.com" }
        }),
        serde_json::json!({
            "type": "hysteria2",
            "tag": "新加坡 · HY2",
            "server": "sg.example.com",
            "server_port": 443,
            "password": "demo",
            "tls": { "enabled": true, "server_name": "sg.example.com" }
        }),
        serde_json::json!({
            "type": "anytls",
            "tag": "香港 · AnyTLS",
            "server": "hk.example.com",
            "server_port": 443,
            "password": "demo",
            "tls": { "enabled": true, "server_name": "hk.example.com" }
        }),
        serde_json::json!({
            "type": "trojan",
            "tag": "美国 · Trojan",
            "server": "us.example.com",
            "server_port": 443,
            "password": "demo",
            "tls": { "enabled": true, "server_name": "us.example.com" }
        }),
    ];
    let sub_id = sample_sub.id.clone();
    service.import_subscription(sample_sub)?;
    service.select_subscription(&sub_id)?;

    let window = AppWindow::new().map_err(|e| anyhow::anyhow!("创建 Slint 主窗口失败：{e}"))?;
    let controller = AppController::new(&window, service);
    controller.wire_callbacks(&window);
    window
        .show()
        .map_err(|e| anyhow::anyhow!("显示无头窗口失败：{e}"))?;

    let finish_job = || -> Result<()> {
        ensure!(window.get_job_busy(), "后台操作未启动");
        while window.get_job_busy() {
            let event = queue
                .recv_timeout(Duration::from_secs(5))
                .context("未收到后台操作结果")?;
            event();
        }
        Ok(())
    };
    let advance = |ms| {
        platform
            .now
            .set(platform.now.get() + Duration::from_millis(ms));
        slint::platform::update_timers_and_animations();
    };

    let out_dir = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_dir)?;

    let render_frame = |w: u32, h: u32| -> Result<SharedPixelBuffer<Rgb8Pixel>> {
        slint::platform::update_timers_and_animations();
        let sw = platform
            .window
            .borrow()
            .clone()
            .context("无头窗口未初始化")?;
        sw.set_size(PhysicalSize::new(w, h));
        sw.request_redraw();
        let mut buffer = SharedPixelBuffer::<Rgb8Pixel>::new(w, h);
        sw.draw_if_needed(|renderer| {
            renderer.render(buffer.make_mut_slice(), w as usize);
        });
        Ok(buffer)
    };

    let render_png = |path: &Path, w: u32, h: u32| -> Result<()> {
        let buffer = render_frame(w, h)?;
        let pixels = buffer.as_bytes();
        // Verify the rendered frame is not completely solid/blank.
        let (chunks, _) = pixels.as_chunks::<3>();
        let first = chunks.first().copied().unwrap_or([0, 0, 0]);
        let varied = chunks.iter().any(|px| *px != first);
        ensure!(varied, "渲染画面全为单色：{}", path.display());
        write_rgb_png(path, w, h, pixels)
    };

    // Light mode: render all 7 pages
    window.global::<Theme>().invoke_set_theme_mode(1);
    controller.refresh_home();
    window.set_home_exit_ip("203.0.113.10".into());
    window.set_home_exit_ipv6("2001:db8::1".into());
    window.set_home_ip_can_probe(true);
    render_png(output_path, phys_w, phys_h)?;
    check_corners(window.window(), false)?;
    window.set_is_maximized(true);
    check_corners(window.window(), true)?;
    window.set_is_maximized(false);

    let pages = [
        (1, "nodes.png"),
        (2, "subscriptions.png"),
        (3, "rules.png"),
        (4, "connections.png"),
        (5, "logs.png"),
        (6, "settings.png"),
    ];
    for (idx, file) in pages {
        window.set_active_page(idx);
        match idx {
            1 => {
                // Enter the page during a job on another page, then finish without navigating.
                controller.set_jobs(1);
                controller.refresh_nodes();
                ensure!(window.get_job_busy(), "任务执行期间未锁定节点操作");
                controller.set_jobs(0);
                ensure!(!window.get_job_busy(), "任务结束后节点操作仍被锁定");
                let mut ns = controller.nodes.borrow_mut();
                ns.delays.insert("东京 · 01 专线".into(), Ok(42));
                ns.delays.insert("新加坡 · HY2".into(), Ok(128));
                ns.delays.insert("香港 · AnyTLS".into(), Ok(26));
                ns.delays.insert("美国 · Trojan".into(), Err(()));
                drop(ns);
                controller.refresh_nodes();
            }
            2 => controller.refresh_subscriptions(),
            3 => {
                controller.refresh_rules();
                let id = controller
                    .service
                    .snapshot()
                    .rulesets
                    .first()
                    .map(|rule| rule.id.clone());
                controller.open_rule_editor(id);
                render_png(&out_dir.join("rule-editor.png"), phys_w, phys_h)?;
                check_corners(window.window(), false)?;
                window.invoke_rule_editor_cancel();
            }
            4 => {
                window.set_connections_running(true);
                window.set_connections_total_count(1);
                controller.conns_model.set_vec(vec![ConnectionItem {
                    id: "demo-1".into(),
                    host: "api.github.com".into(),
                    meta: "TCP · 代理 · firefox".into(),
                    download_text: "↓ 128 KB".into(),
                    upload_text: "↑ 14 KB".into(),
                }]);
            }
            5 => controller.refresh_logs(true),
            6 => controller.refresh_settings(),
            _ => {}
        }
        render_png(&out_dir.join(file), phys_w, phys_h)?;
    }

    // The settings page must remain scrollable without a visible scrollbar.
    {
        let before = render_frame(phys_w, phys_h)?;
        let scroll = |delta_y| {
            window
                .window()
                .dispatch_event(slint::platform::WindowEvent::PointerScrolled {
                    position: slint::LogicalPosition::new(logical_w as f32 / 2.0, 300.0),
                    delta_x: 0.0,
                    delta_y,
                });
        };
        scroll(-250.0);
        let after = render_frame(phys_w, phys_h)?;
        ensure!(before.as_bytes() != after.as_bytes(), "设置页无法向下滚动");
        scroll(250.0);
    }

    // Tall settings render (Light + Dark) so DNS, Test URL, Log Level dropdown, and About are all visually checked
    let tall_h = (1280.0 * scale).round() as u32;
    render_png(&out_dir.join("settings-full.png"), phys_w, tall_h)?;

    // Interactive regression test: click the Theme DropdownSelect in SettingsPage and verify theme switches!
    {
        use slint::platform::{PointerEventButton, WindowEvent};
        let sw = platform
            .window
            .borrow()
            .clone()
            .context("无头窗口未初始化")?;
        let click_at = |x: f32, y: f32| {
            let pos = slint::LogicalPosition::new(x, y);
            sw.dispatch_event(WindowEvent::PointerMoved { position: pos });
            sw.dispatch_event(WindowEvent::PointerPressed {
                position: pos,
                button: PointerEventButton::Left,
            });
            sw.dispatch_event(WindowEvent::PointerReleased {
                position: pos,
                button: PointerEventButton::Left,
            });
            slint::platform::update_timers_and_animations();
        };
        let theme_scale = window.global::<Theme>().get_scale();
        let hdr_h = window.global::<Theme>().get_header_h();
        // Theme DropdownSelect sits in the top SettingRow on the right side
        let drop_x = logical_w as f32 - 90.0;
        let drop_y = 1.0 + hdr_h + 14.0 + 24.0 + (26.0 * theme_scale);
        click_at(drop_x, drop_y);
        render_png(&out_dir.join("settings-menu.png"), phys_w, tall_h)?;
        // Option 2 ("深色") inside the opened PopupWindow below the dropdown button
        let item_h = (34.0 * theme_scale).round();
        let dark_opt_y =
            drop_y + (18.0 * theme_scale) + 4.0 + 6.0 + 2.0 * (item_h + 2.0) + item_h * 0.5;
        click_at(drop_x, dark_opt_y);
        ensure!(
            window.get_settings_form().theme_index == 2 && window.global::<Theme>().get_dark(),
            "点击主题下拉框切换深色失败：theme_index={}, dark={}",
            window.get_settings_form().theme_index,
            window.global::<Theme>().get_dark()
        );
        ensure!(window.get_settings_dirty(), "切换主题后未标记未保存状态");

        // Switch back to Light ("浅色", index 1) via click
        click_at(drop_x, drop_y);
        let light_opt_y = drop_y + (18.0 * theme_scale) + 4.0 + 6.0 + (item_h + 2.0) + item_h * 0.5;
        click_at(drop_x, light_opt_y);
        ensure!(
            window.get_settings_form().theme_index == 1 && !window.global::<Theme>().get_dark(),
            "点击主题下拉框切换浅色失败：theme_index={}, dark={}",
            window.get_settings_form().theme_index,
            window.global::<Theme>().get_dark()
        );
        // Verify invalid settings flash red X on the floating Save button without opening an alert dialog
        {
            let mut form = window.get_settings_form();
            form.tun_mtu = "99999".into();
            window.set_settings_form(form);
            controller.update_settings_dirty_flag();
            controller.save_settings(None);
            ensure!(
                !window.get_dialog().open && window.get_settings_save_feedback() == 2,
                "保存设置失败应直接将按钮置红并显示叉号，不应弹出问题弹窗"
            );
            ensure!(
                window.get_toast_text().contains("MTU"),
                "设置校验应提示具体错误字段"
            );
            advance(200);
            render_png(&out_dir.join("settings-error.png"), phys_w, phys_h)?;
            window.set_toast_text("".into());
            // Editing restores normal save button state
            controller.update_settings_dirty_flag();
            ensure!(
                window.get_settings_save_feedback() == 0,
                "重新编辑设置后未恢复保存按钮状态"
            );
            // Restore baseline for deterministic screenshots
            controller.refresh_settings();
        }
    }

    window.global::<Theme>().invoke_set_theme_mode(2);
    render_png(&out_dir.join("settings-dark.png"), phys_w, tall_h)?;

    // Check clipboard, input and submission failures on their respective buttons.
    window.set_active_page(2);
    window.invoke_subs_open_import();
    window.invoke_import_sub_paste();
    ensure!(
        window.get_import_paste_feedback() == 2 && window.get_import_sub().save_feedback == 0,
        "剪贴板为空时应在粘贴按钮显示红叉"
    );
    window.invoke_import_sub_cancel();
    window.invoke_subs_open_import();
    ensure!(
        window.get_import_paste_feedback() == 0,
        "重新打开导入窗口后仍保留粘贴错误"
    );
    window.set_toast_text("".into());
    let invalid = "not-a-supported-subscription";
    window.set_import_sub_source(invalid.into());
    window.invoke_import_sub_source_edited(invalid.into());
    let state = window.get_import_sub();
    ensure!(
        !state.can_submit && state.hint_is_error && state.save_feedback == 2,
        "无法识别订阅时应在导入按钮显示红叉"
    );

    let sample_url = "https://sub.example.com/api/v1/client/subscribe?token=aerobox-demo";
    window.set_import_sub_source(sample_url.into());
    window.invoke_import_sub_source_edited(sample_url.into());
    ensure!(
        window.get_import_sub().hint.is_empty()
            && window.get_import_sub().can_submit
            && window.get_import_sub().save_feedback == 0,
        "粘贴订阅链接后不应显示底部识别提示"
    );
    render_png(&out_dir.join("import-sub-dark.png"), phys_w, phys_h)?;
    let mut sub_st = window.get_import_sub();
    sub_st.interval_minutes = "0".into();
    window.set_import_sub(sub_st);
    window.invoke_import_sub_submit();
    ensure!(
        !window.get_dialog().open
            && window.get_import_sub().save_feedback == 2
            && window.get_toast_text().contains("更新间隔"),
        "导入校验失败应在按钮上显示红叉并保留错误原因"
    );
    advance(200);
    render_png(&out_dir.join("import-sub-error.png"), phys_w, phys_h)?;
    window.set_import_sub_source(invalid.into());
    window.invoke_import_sub_source_edited(invalid.into());
    advance(1600);
    ensure!(
        window.get_import_sub().save_feedback == 2,
        "上一次提交的定时器清除了当前输入错误"
    );
    window.invoke_import_sub_cancel();
    window.set_toast_text("".into());

    // Verify inline button feedback on update/refresh/action buttons (no alert dialog)
    {
        controller.refresh_subscriptions();
        controller.flash_feedback(FeedbackSlot::SubsUpdateAll, 1);
        ensure!(
            !window.get_dialog().open && window.get_subs_update_all_feedback() == 1,
            "全部更新成功后应将按钮置绿并显示勾号"
        );
        controller.flash_sub_update_feedback(sub_id.clone(), 1);
        controller.refresh_subscriptions();
        let row_fb = controller
            .subs_model
            .row_data(0)
            .map_or(0, |row| row.update_feedback);
        ensure!(
            !window.get_dialog().open && row_fb == 1,
            "单条订阅更新成功后应保留按钮绿色勾号反馈"
        );
        // Missing local source exercises both update jobs without a network dependency.
        let state = controller.service.snapshot();
        let original = &state.subscriptions[0];
        let mut edited = original.clone();
        let missing = controller
            .service
            .dir()
            .join("missing.json")
            .display()
            .to_string();
        edited.source = missing.clone();
        controller.service.save_subscription(original, edited)?;
        controller.refresh_subscriptions();
        window.invoke_subs_update(sub_id.clone().into());
        finish_job()?;
        window.invoke_subs_update_all();
        finish_job()?;
        ensure!(
            !window.get_dialog().open
                && window.get_subs_update_all_feedback() == 2
                && controller
                    .subs_model
                    .row_data(0)
                    .is_some_and(|r| r.has_source && r.update_feedback == 2),
            "单条与全部更新失败后应保留对应按钮的红叉"
        );
        window.global::<Theme>().invoke_set_theme_mode(1);
        advance(200);
        render_png(&out_dir.join("subscriptions-error.png"), phys_w, phys_h)?;
        window.global::<Theme>().invoke_set_theme_mode(2);
        advance(1600);
        ensure!(
            window.get_subs_update_all_feedback() == 0
                && controller
                    .subs_model
                    .row_data(0)
                    .map_or(1, |row| row.update_feedback)
                    == 0,
            "清除订阅更新反馈后未恢复按钮默认状态"
        );

        controller.refresh_rules();
        if let Some(rule) = controller.rules_model.row_data(0) {
            let rid = rule.id.to_string();
            controller.flash_rule_reload_feedback(rid, 2);
            controller.refresh_rules();
            ensure!(
                controller
                    .rules_model
                    .row_data(0)
                    .map_or(0, |r| r.reload_feedback)
                    == 2,
                "规则刷新失败后应显示按钮红色叉号反馈"
            );
            controller.clear_rule_reload_feedback();
        }

        window.set_active_page(3);
        controller.open_rule_editor(None);
        let mut rule = window.get_rule_editor();
        rule.active_tab = 1;
        window.set_rule_editor(rule);
        window.invoke_rule_editor_quick_add();
        ensure!(
            window.get_rule_quick_add_feedback() == 2
                && window.get_rule_editor().save_feedback == 0,
            "快速添加规则失败时应在添加按钮上显示红叉"
        );
        let mut rule = window.get_rule_editor();
        rule.active_tab = 0;
        rule.source = missing.into();
        window.set_rule_editor(rule);
        window.invoke_rule_editor_meta_changed();
        window.invoke_rule_editor_submit();
        finish_job()?;
        let rule = window.get_rule_editor();
        ensure!(
            rule.open
                && !rule.busy
                && rule.save_feedback == 2
                && window.get_toast_text().contains("导入失败"),
            "后台导入规则失败后应保留编辑器并在导入按钮显示红叉"
        );
        window.invoke_rule_editor_cancel();
        window.set_toast_text("".into());

        controller.flash_feedback(FeedbackSlot::ConnsRefresh, 1);
        ensure!(
            window.get_conns_refresh_feedback() == 1,
            "手动刷新连接成功后应显示按钮绿色勾号反馈"
        );
        controller.clear_feedback(FeedbackSlot::ConnsRefresh);

        controller.clear_logs();
        ensure!(
            !window.get_dialog().open && window.get_logs_clear_feedback() == 1,
            "清空日志后应显示按钮绿色勾号反馈"
        );
        controller.clear_feedback(FeedbackSlot::LogsClear);
    }

    // Dark mode home check + large 16pt font scale check
    window.set_active_page(0);
    controller.refresh_home();
    window.set_home_exit_ip("203.0.113.10".into());
    window.set_home_exit_ipv6("2001:db8::1".into());
    window.set_home_ip_can_probe(true);
    render_png(&out_dir.join("home-dark.png"), phys_w, phys_h)?;

    window.global::<Theme>().set_font_pt(16);
    render_png(&out_dir.join("home-16pt.png"), phys_w, phys_h)?;
    window.global::<Theme>().set_font_pt(0);

    // Verify RecoveryWindow also renders cleanly at its native 560x440 logical size
    let rec_w = (560.0 * scale).round() as u32;
    let rec_h = (440.0 * scale).round() as u32;
    let recovery = RecoveryWindow::new().map_err(|e| anyhow::anyhow!("创建恢复窗口失败：{e}"))?;
    recovery.global::<Theme>().invoke_set_theme_mode(1);
    recovery.set_body_text("示例损坏状态检查".into());
    recovery
        .show()
        .map_err(|e| anyhow::anyhow!("显示恢复窗口失败：{e}"))?;
    render_png(&out_dir.join("recovery.png"), rec_w, rec_h)?;
    check_corners(recovery.window(), false)?;

    println!("Slint smoke test rendered 18 views at scale {scale}x ({phys_w}x{phys_h})");
    Ok(())
}

fn write_rgb_png(path: &Path, width: u32, height: u32, rgb: &[u8]) -> Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // color type: Truecolor RGB
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_chunk(&mut out, b"IHDR", &ihdr);

    let stride = (width as usize) * 3;
    let mut raw = Vec::with_capacity((stride + 1) * (height as usize));
    for row in 0..(height as usize) {
        raw.push(0); // filter type None
        let start = row * stride;
        raw.extend_from_slice(&rgb[start..start + stride]);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&raw)?;
    let compressed = encoder.finish()?;
    write_chunk(&mut out, b"IDAT", &compressed);
    write_chunk(&mut out, b"IEND", &[]);

    fs::write(path, out)?;
    Ok(())
}

fn write_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(kind, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32(kind: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in kind.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

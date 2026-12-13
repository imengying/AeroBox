slint::include_modules!();

mod connections;
mod format;
mod home;
mod logs;
mod nodes;
mod rules;
mod settings;
#[cfg(feature = "ui-smoke")]
pub mod smoke;
pub mod startup;
mod subscriptions;

use aerobox_for_linux::{
    engine::Service,
    model::{RuleSet, Subscription},
    platform,
};
use anyhow::{Context, Result};
use slint::{CloseRequestResponse, ComponentHandle, LogicalSize, Timer, TimerMode};
use std::{
    cell::{Cell, RefCell},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::OpenOptionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

pub(super) type DialogAction = Box<dyn FnOnce(Rc<AppController>) + Send>;

thread_local! {
    static ACTIVE_CONTROLLER: RefCell<std::rc::Weak<AppController>> =
        const { RefCell::new(std::rc::Weak::new()) };
}

#[derive(Default)]
struct DialogCallbacks {
    on_primary: Option<DialogAction>,
    on_secondary: Option<DialogAction>,
    on_cancel: Option<DialogAction>,
}

#[derive(Clone)]
pub enum CodeEditorTarget {
    SubscriptionNodes(Subscription),
    RuleContent(String),
}

#[derive(Default)]
pub struct EditorContext {
    pub sub_original: Option<Subscription>,
    pub rule_original: Option<(RuleSet, String)>,
    pub code_target: Option<CodeEditorTarget>,
}

pub struct AppController {
    weak: slint::Weak<AppWindow>,
    pub service: Arc<Service>,
    pub jobs: Cell<usize>,
    toast_timer: RefCell<Option<Timer>>,
    dialog_actions: RefCell<DialogCallbacks>,
    pub home: RefCell<home::HomeState>,
    pub nodes: RefCell<nodes::NodesState>,
    pub connections: RefCell<connections::ConnectionsState>,
    pub logs_rev: Cell<u64>,
    pub settings: RefCell<settings::SettingsState>,
    pub editors: RefCell<EditorContext>,
    pub switching_sub: RefCell<Option<String>>,
    pub updating_sub: RefCell<Option<String>>,
    pub busy_rule: RefCell<Option<String>>,
    auto_updating: Arc<AtomicBool>,
    last_gen: Cell<Option<u64>>,
    last_sub_rev: Cell<u64>,
}

impl AppController {
    pub fn new(window: &AppWindow, service: Arc<Service>) -> Rc<Self> {
        let initial_settings = service.settings();
        let ctrl = Rc::new(Self {
            weak: window.as_weak(),
            last_gen: Cell::new(service.status().generation),
            last_sub_rev: Cell::new(service.subscription_revision()),
            service,
            jobs: Cell::new(0),
            toast_timer: RefCell::new(None),
            dialog_actions: RefCell::new(DialogCallbacks::default()),
            home: RefCell::new(home::HomeState::default()),
            nodes: RefCell::new(nodes::NodesState::default()),
            connections: RefCell::new(connections::ConnectionsState::default()),
            logs_rev: Cell::new(u64::MAX),
            settings: RefCell::new(settings::SettingsState::default()),
            editors: RefCell::new(EditorContext::default()),
            switching_sub: RefCell::new(None),
            updating_sub: RefCell::new(None),
            busy_rule: RefCell::new(None),
            auto_updating: Arc::new(AtomicBool::new(false)),
        });
        ctrl.apply_theme_and_font(&initial_settings.theme, initial_settings.font_size);
        ACTIVE_CONTROLLER.with(|slot| *slot.borrow_mut() = Rc::downgrade(&ctrl));
        ctrl
    }

    pub fn invoke_on_ui(f: impl FnOnce(Rc<AppController>) + Send + 'static) {
        let _ = slint::invoke_from_event_loop(move || {
            let ctrl = ACTIVE_CONTROLLER.with(|slot| slot.borrow().upgrade());
            if let Some(ctrl) = ctrl {
                f(ctrl);
            }
        });
    }

    pub fn window(&self) -> Option<AppWindow> {
        self.weak.upgrade()
    }

    pub fn active_page(&self) -> i32 {
        self.window().map_or(0, |w| w.get_active_page())
    }

    pub fn apply_theme_and_font(&self, theme: &str, font_pt: u32) {
        let Some(win) = self.window() else { return };
        let g = win.global::<Theme>();
        g.set_mode(format::theme_to_index(theme));
        g.set_font_pt(font_pt as i32);
    }

    pub fn update_density(&self) {
        let Some(win) = self.window() else { return };
        let scale = win.window().scale_factor().max(0.5);
        let phys = win.window().size();
        let logical_w = (phys.width as f32 / scale).round() as i32;
        let logical_h = (phys.height as f32 / scale).round() as i32;
        let density = if logical_w <= 0 || logical_h < 600 {
            1.0
        } else if logical_w >= 1700 {
            1.20
        } else if logical_w >= 1100 {
            1.12
        } else {
            1.0
        };
        let g = win.global::<Theme>();
        if (g.get_density() - density).abs() > 0.001 {
            g.set_density(density);
        }
        if !win.window().is_maximized() && !win.window().is_fullscreen() {
            self.service.save_window_geometry(logical_w, logical_h);
        }
    }

    pub fn show_toast(&self, text: &str) {
        let Some(win) = self.window() else { return };
        win.set_toast_text(text.into());
        let timer = Timer::default();
        let weak = self.weak.clone();
        timer.start(TimerMode::SingleShot, Duration::from_secs(3), move || {
            if let Some(w) = weak.upgrade() {
                w.set_toast_text("".into());
            }
        });
        *self.toast_timer.borrow_mut() = Some(timer);
    }

    pub fn show_error(&self, title: &str, err: &anyhow::Error) {
        let message = format!("{err:#}");
        self.service.log_error(format!("{title}: {message}"));
        self.show_dialog(
            DialogState {
                open: true,
                kind: "alert".into(),
                title: title.into(),
                body: message.into(),
                cancel_label: "".into(),
                secondary_label: "".into(),
                primary_label: "知道了".into(),
                primary_destructive: false,
                secondary_destructive: false,
            },
            None,
            None,
            None,
        );
    }

    pub fn show_dialog(
        &self,
        state: DialogState,
        on_primary: Option<DialogAction>,
        on_secondary: Option<DialogAction>,
        on_cancel: Option<DialogAction>,
    ) {
        let Some(win) = self.window() else { return };
        *self.dialog_actions.borrow_mut() = DialogCallbacks {
            on_primary,
            on_secondary,
            on_cancel,
        };
        win.set_dialog(state);
    }

    fn dismiss_dialog(&self) -> DialogCallbacks {
        if let Some(win) = self.window() {
            let mut st = win.get_dialog();
            st.open = false;
            win.set_dialog(st);
        }
        std::mem::take(&mut *self.dialog_actions.borrow_mut())
    }

    pub fn spawn_job<T, F, C>(self: &Rc<Self>, work: F, done: C)
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
        C: FnOnce(Rc<AppController>, Result<T>) + Send + 'static,
    {
        self.jobs.set(self.jobs.get() + 1);
        if let Some(win) = self.window() {
            if !win.get_home_start_busy() {
                win.set_home_controls_enabled(false);
            }
            win.set_subscriptions_busy(true);
            win.set_rules_busy(true);
        }
        std::thread::spawn(move || {
            let res = work();
            Self::invoke_on_ui(move |ctrl| {
                ctrl.jobs.set(ctrl.jobs.get().saturating_sub(1));
                if ctrl.jobs.get() == 0
                    && let Some(win) = ctrl.window()
                {
                    win.set_home_controls_enabled(true);
                    win.set_subscriptions_busy(false);
                    win.set_rules_busy(false);
                }
                done(ctrl, res);
            });
        });
    }

    pub fn navigate(self: &Rc<Self>, target: i32) {
        if self.active_page() == target {
            return;
        }
        self.confirm_unsaved_settings(
            None,
            Box::new(move |ctrl| {
                if ctrl.active_page() == 1 && target != 1 {
                    ctrl.cancel_node_probes();
                }
                if let Some(win) = ctrl.window() {
                    win.set_active_page(target);
                }
                match target {
                    0 => ctrl.refresh_home(),
                    1 => ctrl.refresh_nodes(),
                    2 => ctrl.refresh_subscriptions(),
                    3 => ctrl.refresh_rules(),
                    4 => ctrl.refresh_connections(),
                    5 => ctrl.refresh_logs(true),
                    6 => ctrl.refresh_settings(),
                    _ => {}
                }
            }),
        );
    }

    pub fn wire_callbacks(self: &Rc<Self>, window: &AppWindow) {
        // Navigation
        {
            let ctrl = self.clone();
            window.on_navigate(move |page| ctrl.navigate(page));
        }

        // Home
        {
            let ctrl = self.clone();
            window.on_home_probe_ip(move || ctrl.start_ip_probe());
        }
        {
            let ctrl = self.clone();
            window.on_home_set_routing_mode(move |idx| ctrl.home_set_routing_mode(idx));
        }
        {
            let ctrl = self.clone();
            window.on_home_toggle_system_proxy(move |v| ctrl.home_toggle_system_proxy(v));
        }
        {
            let ctrl = self.clone();
            window.on_home_toggle_tun(move |v| ctrl.home_toggle_tun(v));
        }
        {
            let ctrl = self.clone();
            window.on_home_toggle_start(move || ctrl.home_toggle_start());
        }

        // Nodes
        {
            let ctrl = self.clone();
            window.on_nodes_select(move |tag| ctrl.select_node(tag.into()));
        }
        {
            let ctrl = self.clone();
            window.on_nodes_test_one(move |tag| ctrl.test_single_node(tag.into()));
        }
        {
            let ctrl = self.clone();
            window.on_nodes_test_all(move || ctrl.test_all_nodes());
        }

        // Subscriptions
        {
            let ctrl = self.clone();
            window.on_subs_open_import(move || ctrl.open_import_subscription());
        }
        {
            let ctrl = self.clone();
            window.on_subs_update_all(move || ctrl.update_all_subscriptions());
        }
        {
            let ctrl = self.clone();
            window.on_subs_select(move |id| ctrl.select_subscription(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_subs_edit(move |id| ctrl.open_sub_editor(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_subs_update(move |id| ctrl.update_subscription(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_subs_delete(move |id| ctrl.delete_subscription(id.into()));
        }

        // Rules
        {
            let ctrl = self.clone();
            window.on_rules_open_import(move || ctrl.open_rule_editor(None));
        }
        {
            let ctrl = self.clone();
            window.on_rules_toggle(move |id, v| ctrl.toggle_rule(id.into(), v));
        }
        {
            let ctrl = self.clone();
            window.on_rules_edit_content(move |id| ctrl.open_rule_content_editor(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_rules_reload(move |id| ctrl.reload_rule(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_rules_edit_settings(move |id| ctrl.open_rule_editor(Some(id.into())));
        }
        {
            let ctrl = self.clone();
            window.on_rules_delete(move |id| ctrl.delete_rule(id.into()));
        }

        // Connections
        {
            let ctrl = self.clone();
            window.on_conns_refresh(move || ctrl.refresh_connections());
        }
        {
            let ctrl = self.clone();
            window.on_conns_close_all(move || ctrl.close_all_connections());
        }
        {
            let ctrl = self.clone();
            window.on_conns_close_one(move |id| ctrl.close_connection(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_conns_search_changed(move |_| ctrl.apply_connections_filter());
        }

        // Logs
        {
            let ctrl = self.clone();
            window.on_logs_copy(move || ctrl.copy_logs());
        }
        {
            let ctrl = self.clone();
            window.on_logs_export(move || ctrl.export_logs());
        }
        {
            let ctrl = self.clone();
            window.on_logs_clear(move || ctrl.clear_logs());
        }

        // Settings
        {
            let ctrl = self.clone();
            window.on_settings_theme_changed(move |idx| {
                let pt = ctrl.window().map_or(0, |w| {
                    format::index_to_font_pt(w.get_settings_form().font_size_index)
                });
                ctrl.apply_theme_and_font(format::index_to_theme(idx), pt);
            });
        }
        {
            let ctrl = self.clone();
            window.on_settings_font_size_changed(move |idx| {
                let theme = ctrl.window().map_or("system", |w| {
                    format::index_to_theme(w.get_settings_form().theme_index)
                });
                ctrl.apply_theme_and_font(theme, format::index_to_font_pt(idx));
            });
        }
        {
            let ctrl = self.clone();
            window.on_settings_form_edited(move || ctrl.update_settings_dirty_flag());
        }
        {
            let ctrl = self.clone();
            window.on_settings_save(move || ctrl.save_settings(None));
        }
        {
            let ctrl = self.clone();
            window.on_settings_diagnostics(move || ctrl.run_diagnostics());
        }
        {
            let ctrl = self.clone();
            window.on_settings_open_dir(move || ctrl.open_config_dir());
        }
        {
            let ctrl = self.clone();
            window.on_settings_export_backup(move || ctrl.export_backup());
        }
        {
            let ctrl = self.clone();
            window.on_settings_restore_backup(move || ctrl.restore_backup());
        }
        {
            let ctrl = self.clone();
            window.on_settings_reset(move || ctrl.reset_settings());
        }

        // Import Subscription Overlay
        {
            let ctrl = self.clone();
            window
                .on_import_sub_source_edited(move |raw| ctrl.import_sub_source_edited(raw.into()));
        }
        {
            let ctrl = self.clone();
            window.on_import_sub_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_import_sub();
                    if !st.busy {
                        st.open = false;
                        win.set_import_sub(st);
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_import_sub_submit(move || ctrl.submit_import_subscription());
        }

        // Edit Subscription Overlay
        {
            let ctrl = self.clone();
            window.on_sub_editor_pick_file(move || ctrl.sub_editor_pick_file());
        }
        {
            let ctrl = self.clone();
            window.on_sub_editor_open_nodes(move || ctrl.sub_editor_open_nodes());
        }
        {
            let ctrl = self.clone();
            window.on_sub_editor_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_sub_editor();
                    if !st.busy {
                        st.open = false;
                        win.set_sub_editor(st);
                        ctrl.editors.borrow_mut().sub_original = None;
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_sub_editor_submit(move || ctrl.submit_sub_editor());
        }

        // Rule Editor Overlay
        {
            let ctrl = self.clone();
            window.on_rule_editor_meta_changed(move || ctrl.rule_editor_meta_changed());
        }
        {
            let ctrl = self.clone();
            window.on_rule_editor_quick_add(move || ctrl.rule_editor_quick_add());
        }
        {
            let ctrl = self.clone();
            window.on_rule_editor_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_rule_editor();
                    if !st.busy {
                        st.open = false;
                        win.set_rule_editor(st);
                        ctrl.editors.borrow_mut().rule_original = None;
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_rule_editor_submit(move || ctrl.submit_rule_editor());
        }

        // Code Editor Overlay
        {
            let ctrl = self.clone();
            window.on_code_editor_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_code_editor();
                    if !st.busy {
                        st.open = false;
                        win.set_code_editor(st);
                        ctrl.editors.borrow_mut().code_target = None;
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_code_editor_submit(move || ctrl.submit_code_editor());
        }

        // Alert / Confirm / Unsaved Dialog Overlay
        {
            let ctrl = self.clone();
            window.on_dialog_cancel(move || {
                let cbs = ctrl.dismiss_dialog();
                if let Some(cb) = cbs.on_cancel {
                    cb(ctrl.clone());
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_dialog_secondary(move || {
                let cbs = ctrl.dismiss_dialog();
                if let Some(cb) = cbs.on_secondary {
                    cb(ctrl.clone());
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_dialog_primary(move || {
                let cbs = ctrl.dismiss_dialog();
                if let Some(cb) = cbs.on_primary {
                    cb(ctrl.clone());
                }
            });
        }
    }

    fn run_due_subscription_updates(self: &Rc<Self>) {
        if self.jobs.get() > 0 || self.auto_updating.swap(true, Ordering::SeqCst) {
            return;
        }
        let service = self.service.clone();
        let flag = self.auto_updating.clone();
        std::thread::spawn(move || {
            let updated = service.update_due_subscriptions();
            flag.store(false, Ordering::SeqCst);
            if let Ok(count) = updated
                && count > 0
            {
                Self::invoke_on_ui(move |ctrl| {
                    if ctrl.active_page() == 2 {
                        ctrl.refresh_subscriptions();
                    } else if ctrl.active_page() == 1 {
                        ctrl.refresh_nodes();
                    }
                });
            }
        });
    }
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    let mut clipboard = arboard::Clipboard::new().context("无法访问系统剪贴板")?;
    clipboard
        .set_text(text.to_owned())
        .context("写入系统剪贴板失败")
}

pub fn init_desktop_backend(width: i32, height: i32) {
    use slint::winit_030::winit::dpi::LogicalSize as WinitLogicalSize;
    #[cfg(target_os = "linux")]
    use slint::winit_030::winit::platform::{
        wayland::WindowAttributesExtWayland, x11::WindowAttributesExtX11,
    };

    let _ = slint::BackendSelector::new()
        .with_winit_window_attributes_hook(move |attrs| {
            let attrs =
                attrs.with_inner_size(WinitLogicalSize::new(width.max(480), height.max(400)));
            #[cfg(target_os = "linux")]
            let attrs = WindowAttributesExtWayland::with_name(attrs, platform::APP_ID, "");
            #[cfg(target_os = "linux")]
            let attrs = WindowAttributesExtX11::with_name(attrs, platform::APP_ID, "AeroBox");
            attrs
        })
        .select();
}

struct SingleInstance {
    _lock: File,
    sock_path: PathBuf,
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn try_acquire_instance(dir: &Path) -> Result<Option<(SingleInstance, UnixListener)>> {
    fs::create_dir_all(dir)?;
    let lock_path = dir.join(".instance.lock");
    let sock_path = dir.join(".instance.sock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            if let Ok(mut stream) = UnixStream::connect(&sock_path) {
                let _ = stream.write_all(b"activate\n");
            }
            return Ok(None);
        }
        return Err(err.into());
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    Ok(Some((
        SingleInstance {
            _lock: lock,
            sock_path,
        },
        listener,
    )))
}

pub fn run(service: Arc<Service>) -> Result<ExitCode> {
    let Some((_instance, listener)) = try_acquire_instance(&service.dir())? else {
        return Ok(ExitCode::SUCCESS);
    };

    let geom = service.window_geometry();
    init_desktop_backend(geom.width, geom.height);

    let window = AppWindow::new().map_err(|e| anyhow::anyhow!("创建应用窗口失败：{e}"))?;
    window
        .window()
        .set_size(LogicalSize::new(geom.width as f32, geom.height as f32));

    let controller = AppController::new(&window, service.clone());
    controller.wire_callbacks(&window);
    controller.refresh_home();

    // Close guard (unsaved settings prompt + save window size)
    {
        let ctrl = controller.clone();
        window.window().on_close_requested(move || {
            ctrl.update_density();
            if ctrl.active_page() == 6 && ctrl.settings_dirty() {
                ctrl.confirm_unsaved_settings(
                    None,
                    Box::new(|ctrl| {
                        if let Some(win) = ctrl.window() {
                            let _ = win.hide();
                        }
                    }),
                );
                CloseRequestResponse::KeepWindowShown
            } else {
                CloseRequestResponse::HideWindow
            }
        });
    }

    // Listen for secondary instance activation requests
    {
        let weak = window.as_weak();
        std::thread::Builder::new()
            .name("aerobox-ipc".into())
            .spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let mut buf = [0u8; 32];
                    if stream.read(&mut buf).is_ok() {
                        let weak = weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = weak.upgrade() {
                                let _ = win.show();
                            }
                        });
                    }
                }
            })?;
    }

    // Startup recovery: system proxy + leftover TUN state
    {
        let service_rec = service.clone();
        std::thread::spawn(move || {
            let proxy_res = platform::recover_proxy();
            if let Ok(true) = proxy_res {
                service_rec.log("已处理上次会话的系统代理恢复记录");
            }
            if let Err(err) = service_rec.recover_tun_state() {
                service_rec.log_error(format!("{err:#}"));
            }
            AppController::invoke_on_ui(move |ctrl| {
                if let Err(err) = proxy_res {
                    ctrl.show_error("初始化桌面连接失败", &err);
                }
                ctrl.refresh_home();
            });
        });
    }

    // Service change subscription watcher
    {
        let mut rx = service.subscribe_changes();
        std::thread::Builder::new()
            .name("aerobox-watch".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("watch runtime");
                rt.block_on(async {
                    while rx.changed().await.is_ok() {
                        AppController::invoke_on_ui(move |ctrl| {
                            let cur_gen = ctrl.service.status().generation;
                            let cur_rev = ctrl.service.subscription_revision();
                            let gen_changed = cur_gen != ctrl.last_gen.replace(cur_gen);
                            let rev_changed = cur_rev != ctrl.last_sub_rev.replace(cur_rev);
                            if ctrl.active_page() == 0 {
                                ctrl.refresh_home();
                            } else if ctrl.jobs.get() == 0 {
                                if ctrl.active_page() == 1 && (gen_changed || rev_changed) {
                                    ctrl.refresh_nodes();
                                } else if ctrl.active_page() == 2 && rev_changed {
                                    ctrl.refresh_subscriptions();
                                }
                            }
                        });
                    }
                });
            })?;
    }

    // 1-second UI tick timer (Home metrics, Logs refresh, window density/size sync)
    let tick_timer = Timer::default();
    {
        let ctrl = controller.clone();
        tick_timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            ctrl.update_density();
            match ctrl.active_page() {
                0 => ctrl.tick_home(),
                5 => ctrl.refresh_logs(false),
                _ => {}
            }
        });
    }

    // Auto-update subscriptions: 5s initial + 60s recurring
    let initial_update_timer = Timer::default();
    {
        let ctrl = controller.clone();
        initial_update_timer.start(TimerMode::SingleShot, Duration::from_secs(5), move || {
            ctrl.run_due_subscription_updates();
        });
    }
    let recurring_update_timer = Timer::default();
    {
        let ctrl = controller.clone();
        recurring_update_timer.start(TimerMode::Repeated, Duration::from_secs(60), move || {
            ctrl.run_due_subscription_updates();
        });
    }

    // Keep timers alive across event loop
    let _timers = (tick_timer, initial_update_timer, recurring_update_timer);

    window
        .run()
        .map_err(|e| anyhow::anyhow!("运行应用主循环失败：{e}"))?;
    Ok(ExitCode::SUCCESS)
}

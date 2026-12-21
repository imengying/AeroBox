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
    model::{self, RuleSet, Subscription},
    platform,
};
use anyhow::{Context, Result};
use slint::{
    CloseRequestResponse, ComponentHandle, LogicalSize, ModelRc, Timer, TimerMode, VecModel,
};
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
    RuleContent(RuleSet),
}

#[derive(Default)]
pub struct EditorContext {
    pub sub_original: Option<Subscription>,
    pub rule_original: Option<(RuleSet, String)>,
    pub code_target: Option<CodeEditorTarget>,
    rule_editor_generation: u64,
}

pub struct AppController {
    weak: slint::Weak<AppWindow>,
    pub service: Arc<Service>,
    pub jobs: Cell<usize>,
    toast_timer: RefCell<Option<Timer>>,
    settings_save_timer: RefCell<Option<Timer>>,
    editor_feedback_timer: RefCell<Option<Timer>>,
    dialog_actions: RefCell<DialogCallbacks>,
    pub nodes_model: Rc<VecModel<NodeItem>>,
    pub subs_model: Rc<VecModel<SubscriptionItem>>,
    pub rules_model: Rc<VecModel<RuleItem>>,
    pub conns_model: Rc<VecModel<ConnectionItem>>,
    pub home: RefCell<home::HomeState>,
    pub nodes: RefCell<nodes::NodesState>,
    pub connections: RefCell<connections::ConnectionsState>,
    pub logs_rev: Cell<u64>,
    pub settings: RefCell<settings::SettingsState>,
    pub editors: RefCell<EditorContext>,
    pub updating_sub: RefCell<Option<String>>,
    pub busy_rule: RefCell<Option<String>>,
    auto_updating: Arc<AtomicBool>,
    last_gen: Cell<Option<u64>>,
    last_sub_rev: Cell<u64>,
}

impl AppController {
    pub fn new(window: &AppWindow, service: Arc<Service>) -> Rc<Self> {
        let initial_settings = service.settings();
        let nodes_model = Rc::new(VecModel::<NodeItem>::default());
        let subs_model = Rc::new(VecModel::<SubscriptionItem>::default());
        let rules_model = Rc::new(VecModel::<RuleItem>::default());
        let conns_model = Rc::new(VecModel::<ConnectionItem>::default());
        window.set_nodes_list(ModelRc::from(nodes_model.clone()));
        window.set_subscriptions_list(ModelRc::from(subs_model.clone()));
        window.set_rules_list(ModelRc::from(rules_model.clone()));
        window.set_connections_list(ModelRc::from(conns_model.clone()));

        let ctrl = Rc::new(Self {
            weak: window.as_weak(),
            last_gen: Cell::new(service.status().generation),
            last_sub_rev: Cell::new(service.subscription_revision()),
            service,
            jobs: Cell::new(0),
            toast_timer: RefCell::new(None),
            settings_save_timer: RefCell::new(None),
            editor_feedback_timer: RefCell::new(None),
            dialog_actions: RefCell::new(DialogCallbacks::default()),
            nodes_model,
            subs_model,
            rules_model,
            conns_model,
            home: RefCell::new(home::HomeState::default()),
            nodes: RefCell::new(nodes::NodesState::default()),
            connections: RefCell::new(connections::ConnectionsState::default()),
            logs_rev: Cell::new(u64::MAX),
            settings: RefCell::new(settings::SettingsState::default()),
            editors: RefCell::new(EditorContext::default()),
            updating_sub: RefCell::new(None),
            busy_rule: RefCell::new(None),
            auto_updating: Arc::new(AtomicBool::new(false)),
        });
        window
            .global::<Theme>()
            .set_system_font_px(platform::system_font_px());
        ctrl.apply_theme_and_font(initial_settings.theme, initial_settings.font_size);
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

    pub fn sync_system_color_scheme(&self) {
        let Some(win) = self.window() else { return };
        let is_dark = i_slint_core::context::with_existing_context(|ctx| {
            ctx.color_scheme(None) == i_slint_core::items::ColorScheme::Dark
        })
        .unwrap_or(false);
        let g = win.global::<Theme>();
        if g.get_system_dark() != is_dark {
            g.set_system_dark(is_dark);
        }
    }

    pub fn apply_theme_and_font(&self, theme: model::ThemeMode, font_pt: u32) {
        let Some(win) = self.window() else { return };
        self.sync_system_color_scheme();
        let g = win.global::<Theme>();
        g.invoke_set_theme_mode(format::theme_to_index(theme));
        g.set_font_pt(font_pt as i32);
    }

    pub fn update_density(&self) {
        let Some(win) = self.window() else { return };
        self.sync_system_color_scheme();
        let maximized = win.window().is_maximized();
        if win.get_is_maximized() != maximized {
            win.set_is_maximized(maximized);
        }
        let scale = win.window().scale_factor().max(0.5);
        let phys = win.window().size();
        let logical_w = (phys.width as f32 / scale).round() as i32;
        let logical_h = (phys.height as f32 / scale).round() as i32;
        let density = if logical_w <= 0 || logical_h < 600 {
            1.0
        } else if logical_w >= 1700 {
            1.15
        } else if logical_w >= 1200 {
            1.06
        } else {
            1.0
        };
        let g = win.global::<Theme>();
        if (g.get_density() - density).abs() > 0.001 {
            g.set_density(density);
        }
        if !maximized && !win.window().is_fullscreen() {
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

    pub fn clear_settings_save_feedback(&self) {
        *self.settings_save_timer.borrow_mut() = None;
        if let Some(win) = self.window()
            && win.get_settings_save_feedback() != 0
        {
            win.set_settings_save_feedback(0);
        }
    }

    pub fn flash_settings_save_feedback(&self, feedback: i32) {
        let Some(win) = self.window() else { return };
        win.set_settings_save_feedback(feedback);
        let delay = if feedback == 1 {
            Duration::from_millis(1200)
        } else {
            Duration::from_millis(1600)
        };
        let timer = Timer::default();
        let weak = self.weak.clone();
        timer.start(TimerMode::SingleShot, delay, move || {
            if let Some(w) = weak.upgrade() {
                w.set_settings_save_feedback(0);
            }
        });
        *self.settings_save_timer.borrow_mut() = Some(timer);
    }

    pub fn clear_editor_feedback(&self) {
        *self.editor_feedback_timer.borrow_mut() = None;
    }

    pub fn schedule_editor_feedback(
        self: &Rc<Self>,
        delay: Duration,
        action: impl FnOnce(Rc<AppController>) + 'static,
    ) {
        let timer = Timer::default();
        let weak_ctrl = Rc::downgrade(self);
        let mut action = Some(action);
        timer.start(TimerMode::SingleShot, delay, move || {
            if let (Some(ctrl), Some(f)) = (weak_ctrl.upgrade(), action.take()) {
                f(ctrl);
            }
        });
        *self.editor_feedback_timer.borrow_mut() = Some(timer);
    }

    pub fn show_error(&self, title: &str, err: &anyhow::Error) {
        let message = format!("{err:#}");
        self.service.log_error(format!("{title}: {message}"));
        self.show_dialog(
            DialogState {
                open: true,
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

    fn set_jobs(&self, count: usize) {
        self.jobs.set(count);
        if let Some(win) = self.window() {
            win.set_job_busy(count > 0);
        }
    }

    pub fn spawn_job<T, F, C>(self: &Rc<Self>, work: F, done: C)
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
        C: FnOnce(Rc<AppController>, Result<T>) + Send + 'static,
    {
        self.set_jobs(self.jobs.get() + 1);
        Service::executor().spawn_blocking(move || {
            let res = work();
            Self::invoke_on_ui(move |ctrl| {
                ctrl.set_jobs(ctrl.jobs.get().saturating_sub(1));
                done(ctrl, res);
                trim_heap();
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
                if ctrl.active_page() == 6 && target != 6 {
                    ctrl.clear_settings_save_feedback();
                }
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
                trim_heap();
            }),
        );
    }

    pub fn wire_callbacks(self: &Rc<Self>, window: &AppWindow) {
        use i_slint_backend_winit::WinitWindowAccessor;

        // Intercept titlebar drag & double-click in winit BEFORE Slint sets `pressed = true`,
        // avoiding Wayland's missing release event from locking Slint's mouse grabber.
        {
            let weak_hdr = window.as_weak();
            let weak_ctrl = window.as_weak();
            let weak_modal = window.as_weak();
            let weak_max = window.as_weak();
            install_titlebar_drag_hook(
                window.window(),
                move || {
                    weak_hdr
                        .upgrade()
                        .map_or(40.0, |w| w.global::<Theme>().get_header_h())
                },
                move || {
                    let s = weak_ctrl
                        .upgrade()
                        .map_or(1.0, |w| w.global::<Theme>().get_scale());
                    124.0 * s
                },
                move || weak_modal.upgrade().is_some_and(|w| !w.get_has_modal()),
                move || {
                    if let Some(w) = weak_max.upgrade() {
                        let next = !w.window().is_maximized();
                        let _ = w.window().with_winit_window(|ww| {
                            ww.set_maximized(next);
                        });
                        w.set_is_maximized(next);
                    }
                },
            );
        }

        // Frameless window control buttons
        {
            let weak = window.as_weak();
            window.on_window_minimize(move || {
                if let Some(w) = weak.upgrade() {
                    let _ = w.window().with_winit_window(|ww| {
                        ww.set_minimized(true);
                    });
                }
            });
        }
        {
            let weak = window.as_weak();
            window.on_window_toggle_maximize(move || {
                if let Some(w) = weak.upgrade() {
                    let next = !w.window().is_maximized();
                    let _ = w.window().with_winit_window(|ww| {
                        ww.set_maximized(next);
                    });
                    w.set_is_maximized(next);
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_window_close(move || {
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
                } else if let Some(win) = ctrl.window() {
                    let _ = win.hide();
                }
            });
        }

        // Navigation & desktop keyboard shortcuts
        {
            let ctrl = self.clone();
            window.on_navigate(move |page| ctrl.navigate(page));
        }
        {
            let ctrl = self.clone();
            window.on_shortcut_escape(move || ctrl.handle_shortcut_escape());
        }
        {
            let ctrl = self.clone();
            window.on_shortcut_save(move || ctrl.handle_shortcut_save());
        }
        {
            let ctrl = self.clone();
            window.on_shortcut_refresh(move || ctrl.handle_shortcut_refresh());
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
                let theme = ctrl.window().map_or(model::ThemeMode::System, |w| {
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
            window.on_import_sub_paste(move || ctrl.import_sub_paste());
        }
        {
            let ctrl = self.clone();
            window.on_import_sub_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_import_sub();
                    if !st.busy {
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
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
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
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
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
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
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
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

    fn handle_shortcut_escape(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        if win.get_dialog().open {
            let cbs = self.dismiss_dialog();
            if let Some(cb) = cbs.on_cancel {
                cb(self.clone());
            }
            return;
        }
        let mut code = win.get_code_editor();
        if code.open {
            if !code.busy {
                self.clear_editor_feedback();
                code.open = false;
                code.save_feedback = 0;
                win.set_code_editor(code);
                self.editors.borrow_mut().code_target = None;
            }
            return;
        }
        let mut rule = win.get_rule_editor();
        if rule.open {
            if !rule.busy {
                self.clear_editor_feedback();
                rule.open = false;
                rule.save_feedback = 0;
                win.set_rule_editor(rule);
                self.editors.borrow_mut().rule_original = None;
            }
            return;
        }
        let mut sub_ed = win.get_sub_editor();
        if sub_ed.open {
            if !sub_ed.busy {
                self.clear_editor_feedback();
                sub_ed.open = false;
                sub_ed.save_feedback = 0;
                win.set_sub_editor(sub_ed);
                self.editors.borrow_mut().sub_original = None;
            }
            return;
        }
        let mut imp = win.get_import_sub();
        if imp.open && !imp.busy {
            self.clear_editor_feedback();
            imp.open = false;
            imp.save_feedback = 0;
            win.set_import_sub(imp);
        }
    }

    fn handle_shortcut_save(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        if win.get_has_modal() {
            return;
        }
        if self.active_page() == 6 && self.settings_dirty() {
            self.save_settings(None);
        }
    }

    fn handle_shortcut_refresh(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        if win.get_has_modal() {
            return;
        }
        match self.active_page() {
            0 if win.get_home_ip_can_probe() => self.start_ip_probe(),
            4 => self.refresh_connections(),
            5 => self.refresh_logs(true),
            _ => {}
        }
    }

    fn run_due_subscription_updates(self: &Rc<Self>) {
        if self.jobs.get() > 0 || self.auto_updating.swap(true, Ordering::SeqCst) {
            return;
        }
        let service = self.service.clone();
        let flag = self.auto_updating.clone();
        Service::executor().spawn_blocking(move || {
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
                    trim_heap();
                });
            } else {
                trim_heap();
            }
        });
    }
}

#[cfg(target_env = "gnu")]
fn trim_heap() {
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(not(target_env = "gnu"))]
fn trim_heap() {}

pub(super) fn install_titlebar_drag_hook(
    window: &slint::Window,
    header_height: impl Fn() -> f32 + 'static,
    controls_width: impl Fn() -> f32 + 'static,
    can_drag: impl Fn() -> bool + 'static,
    on_double_click: impl Fn() + 'static,
) {
    use i_slint_backend_winit::{
        EventResult, WinitWindowAccessor,
        winit::event::{ElementState, MouseButton, WindowEvent as WinitEvent},
    };
    let cursor_pos = Rc::new(Cell::new((0.0f32, 0.0f32)));
    let last_click = Rc::new(Cell::new(None::<std::time::Instant>));
    window.on_winit_window_event(move |win, event| {
        let scale = win.scale_factor().max(0.5);
        match event {
            WinitEvent::CursorMoved { position, .. } => {
                cursor_pos.set((position.x as f32 / scale, position.y as f32 / scale));
                EventResult::Propagate
            }
            WinitEvent::MouseInput {
                state: ElementState::Pressed,
                button: MouseButton::Left,
                ..
            } => {
                if !can_drag() {
                    return EventResult::Propagate;
                }
                let (x, y) = cursor_pos.get();
                let phys = win.size();
                let logical_w = phys.width as f32 / scale;
                let border = if win.is_maximized() { 0.0 } else { 6.0 };
                let hdr_h = header_height();
                let ctrl_w = controls_width();
                let in_titlebar =
                    y >= border && y < hdr_h && x >= border && x < (logical_w - ctrl_w);
                if !in_titlebar {
                    return EventResult::Propagate;
                }
                let now = std::time::Instant::now();
                let is_double = last_click
                    .get()
                    .is_some_and(|prev| now.duration_since(prev) <= Duration::from_millis(350));
                if is_double {
                    last_click.set(None);
                    on_double_click();
                } else {
                    last_click.set(Some(now));
                    let _ = win.with_winit_window(|ww| {
                        let _ = ww.drag_window();
                    });
                }
                EventResult::PreventDefault
            }
            _ => EventResult::Propagate,
        }
    });
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    use slint::platform::Clipboard;
    i_slint_core::context::with_existing_context(|ctx| {
        ctx.platform()
            .set_clipboard_text(text, Clipboard::DefaultClipboard);
    })
    .map_err(|e| anyhow::anyhow!("Wayland 剪贴板未就绪：{e}"))
}

pub fn read_clipboard() -> Result<String> {
    use slint::platform::Clipboard;
    i_slint_core::context::with_existing_context(|ctx| {
        ctx.platform().clipboard_text(Clipboard::DefaultClipboard)
    })
    .map_err(|e| anyhow::anyhow!("Wayland 剪贴板未就绪：{e}"))?
    .filter(|s| !s.is_empty())
    .context("系统剪贴板为空或不可读")
}

pub fn init_desktop_backend(width: i32, height: i32) -> Result<()> {
    use i_slint_backend_winit::winit::{
        dpi::LogicalSize as WinitLogicalSize, platform::wayland::WindowAttributesExtWayland,
    };

    if i_slint_core::context::with_existing_context(|_| ()).is_ok() {
        return Ok(());
    }
    let backend = i_slint_backend_winit::Backend::builder()
        .with_window_attributes_hook(move |attrs| {
            let attrs =
                attrs.with_inner_size(WinitLogicalSize::new(width.max(480), height.max(400)));
            WindowAttributesExtWayland::with_name(attrs, platform::APP_ID, "")
        })
        .build()
        .map_err(|e| anyhow::anyhow!("初始化 Wayland 图形后端失败（仅支持 Wayland）：{e}"))?;
    // Register the winit Backend directly (never wrapped) so SlintContext invokes its internal
    // `bind_context` hook and initializes the winit event loop & XDG portal theme watcher.
    slint::platform::set_platform(Box::new(backend))
        .map_err(|e| anyhow::anyhow!("注册 Slint Wayland 平台失败：{e}"))?;
    Ok(())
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
    init_desktop_backend(geom.width, geom.height)?;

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
                use i_slint_backend_winit::WinitWindowAccessor;
                for mut stream in listener.incoming().flatten() {
                    let mut buf = [0u8; 32];
                    if stream.read(&mut buf).is_ok() {
                        let weak = weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = weak.upgrade() {
                                let _ = win.show();
                                let _ = win.window().with_winit_window(|ww| {
                                    ww.set_minimized(false);
                                    ww.focus_window();
                                });
                            }
                        });
                    }
                }
            })?;
    }

    // Startup recovery: system proxy + leftover TUN state
    {
        let service_rec = service.clone();
        Service::executor().spawn_blocking(move || {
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

    // Service change subscription watcher (directly on shared Tokio executor)
    {
        let mut rx = service.subscribe_changes();
        Service::executor().spawn(async move {
            while rx.changed().await.is_ok() {
                AppController::invoke_on_ui(move |ctrl| {
                    let cur_gen = ctrl.service.status().generation;
                    let cur_rev = ctrl.service.subscription_revision();
                    let gen_changed = cur_gen != ctrl.last_gen.replace(cur_gen);
                    let rev_changed = cur_rev != ctrl.last_sub_rev.replace(cur_rev);
                    if ctrl.active_page() == 0 {
                        ctrl.refresh_home();
                    } else if ctrl.active_page() == 1 && (gen_changed || rev_changed) {
                        ctrl.refresh_nodes();
                    } else if ctrl.active_page() == 2 && rev_changed {
                        ctrl.refresh_subscriptions();
                    } else if ctrl.active_page() == 4 && gen_changed {
                        ctrl.refresh_connections();
                    }
                });
            }
        });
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

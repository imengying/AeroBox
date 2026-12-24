slint::include_modules!();

mod callbacks;
mod connections;
mod desktop;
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

pub use desktop::{copy_to_clipboard, init_desktop_backend, read_clipboard, run};
use desktop::{install_titlebar_drag_hook, trim_heap};

use aerobox_for_linux::{
    engine::Service,
    model::{self, RuleSet, Subscription},
    platform,
};
use anyhow::Result;
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};
use std::{
    cell::{Cell, RefCell},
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

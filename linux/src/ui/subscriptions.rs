use super::{
    AppController, CodeEditorState, CodeEditorTarget, DialogState, FeedbackSlot, ImportSubState,
    SubEditorState, SubscriptionItem, format,
};
use aerobox_for_linux::{engine::Service, model, subscription};
use anyhow::{Context, ensure};
use std::{rc::Rc, time::Duration};

impl AppController {
    pub fn refresh_subscriptions(self: &Rc<Self>) {
        let state = self.service.snapshot();
        let active = &state.settings.active_subscription;
        let now = model::now();
        let updating = self.updating_sub.borrow().clone();
        let update_feedback = self.sub_update_feedback.borrow().clone();

        let items: Vec<SubscriptionItem> = state
            .subscriptions
            .iter()
            .map(|sub| {
                let used = sub.upload.saturating_add(sub.download);
                let has_quota = sub.total > 0;
                let progress = if has_quota {
                    (used as f64 / sub.total as f64).min(1.0) as f32
                } else {
                    0.0
                };
                let usage_text = if has_quota {
                    format!(
                        "已用 {} / {}",
                        format::bytes(used),
                        format::bytes(sub.total)
                    )
                } else if sub.source.is_empty() {
                    "本地订阅".into()
                } else {
                    "在线订阅".into()
                };
                let expiry_text = if sub.expires > 0 {
                    format!("{} 到期", format::format_date(sub.expires))
                } else {
                    String::new()
                };
                SubscriptionItem {
                    selected: &sub.id == active,
                    updating: updating.as_deref() == Some(sub.id.as_str()),
                    has_source: !sub.source.trim().is_empty(),
                    expired: sub.expires > 0 && sub.expires <= now,
                    expiry_text: expiry_text.into(),
                    has_quota,
                    progress,
                    usage_text: usage_text.into(),
                    updated_text: format::format_updated(sub.updated).into(),
                    node_count: model::selectable_nodes(&sub.nodes).count() as i32,
                    update_feedback: update_feedback
                        .as_ref()
                        .filter(|(fb_id, _)| fb_id == &sub.id)
                        .map_or(0, |(_, fb)| *fb),
                    id: sub.id.as_str().into(),
                    name: sub.name.as_str().into(),
                }
            })
            .collect();

        self.subs_model.set_vec(items);
    }

    pub fn open_import_subscription(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        self.clear_editor_feedback();
        self.clear_feedback(FeedbackSlot::ImportPaste);
        win.set_import_sub_source("".into());
        win.set_import_sub(ImportSubState {
            open: true,
            name: "".into(),
            hint: "".into(),
            hint_is_error: false,
            can_submit: false,
            auto_update_enabled: true,
            auto_update: true,
            interval_minutes: model::UPDATE_INTERVAL_DEFAULT_MINUTES.to_string().into(),
            busy: false,
            save_feedback: 0,
        });
    }

    pub fn import_sub_paste(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        match super::read_clipboard() {
            Ok(text) => {
                win.set_import_sub_source(text.clone().into());
                self.import_sub_source_edited(text);
            }
            Err(err) => self.flash_feedback_error(FeedbackSlot::ImportPaste, "粘贴失败", "", &err),
        }
    }

    pub fn import_sub_source_edited(self: &Rc<Self>, raw: String) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_import_sub();
        self.clear_editor_feedback();
        let trimmed = raw.trim();
        st.save_feedback = 0;
        if trimmed.is_empty() {
            st.hint = "".into();
            st.hint_is_error = false;
            st.can_submit = false;
            st.auto_update_enabled = true;
        } else {
            match subscription::import_input(trimmed) {
                Ok(sub) => {
                    st.hint_is_error = false;
                    st.can_submit = true;
                    if !sub.source.is_empty() {
                        st.hint = "".into();
                        st.auto_update_enabled = true;
                    } else {
                        let count = model::selectable_nodes(&sub.nodes).count();
                        let skipped = sub.import_issues.len();
                        st.hint = if skipped > 0 {
                            format!("识别到 {count} 个节点，{skipped} 个节点无法导入").into()
                        } else {
                            format!("识别到 {count} 个节点").into()
                        };
                        st.auto_update_enabled = false;
                    }
                }
                Err(err) => {
                    st.hint = format!("无法识别：{err:#}").into();
                    st.hint_is_error = true;
                    st.can_submit = false;
                    st.save_feedback = 2;
                    st.auto_update_enabled = false;
                }
            }
        }
        win.set_import_sub(st);
    }

    pub fn submit_import_subscription(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_import_sub();
        if st.busy {
            return;
        }
        let raw_source = win.get_import_sub_source().to_string();
        let parsed = (|| -> anyhow::Result<model::Subscription> {
            let mut sub = subscription::import_input(raw_source.trim())?;
            let custom_name = st.name.trim();
            if !custom_name.is_empty() {
                sub.name = custom_name.to_owned();
            }
            if !sub.source.is_empty() {
                sub.auto_update = st.auto_update;
                if sub.auto_update {
                    let mins: u32 = st
                        .interval_minutes
                        .trim()
                        .parse()
                        .context("更新间隔须为整数分钟")?;
                    ensure!(
                        (1..=model::UPDATE_INTERVAL_MAX_MINUTES).contains(&mins),
                        "更新间隔须在 1 到 {} 分钟之间",
                        model::UPDATE_INTERVAL_MAX_MINUTES
                    );
                    sub.update_interval_minutes = mins;
                }
            } else {
                sub.auto_update = false;
            }
            Ok(sub)
        })();

        let sub = match parsed {
            Ok(sub) => sub,
            Err(err) => {
                self.flash_import_sub_error(&err);
                return;
            }
        };

        self.clear_editor_feedback();
        st.busy = true;
        st.save_feedback = 0;
        win.set_import_sub(st);

        let service = self.service.clone();
        self.spawn_job(
            move || service.import_subscription(sub),
            move |ctrl, result| {
                let Some(win) = ctrl.window() else { return };
                match result {
                    Ok(()) => {
                        let mut st = win.get_import_sub();
                        st.busy = true;
                        st.save_feedback = 1;
                        win.set_import_sub(st);
                        ctrl.refresh_subscriptions();
                        ctrl.refresh_home();
                        ctrl.schedule_editor_feedback(Duration::from_millis(650), |ctrl| {
                            if let Some(win) = ctrl.window() {
                                let mut st = win.get_import_sub();
                                st.open = false;
                                st.busy = false;
                                st.save_feedback = 0;
                                win.set_import_sub(st);
                            }
                        });
                    }
                    Err(err) => ctrl.flash_import_sub_error(&err),
                }
            },
        );
    }

    fn flash_import_sub_error(self: &Rc<Self>, err: &anyhow::Error) {
        self.service.log_error(format!("导入订阅失败: {err:#}"));
        self.show_toast(&format!("导入失败，{err:#}"));
        if let Some(win) = self.window() {
            let mut st = win.get_import_sub();
            st.busy = false;
            st.save_feedback = 2;
            win.set_import_sub(st);
            self.schedule_editor_feedback(Duration::from_millis(1500), |ctrl| {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_import_sub();
                    if st.open && st.save_feedback == 2 {
                        st.save_feedback = 0;
                        win.set_import_sub(st);
                    }
                }
            });
        }
    }

    pub fn select_subscription(self: &Rc<Self>, id: String) {
        if self.jobs.get() > 0 {
            return;
        }

        let service = self.service.clone();
        self.spawn_job(
            move || service.select_subscription(&id),
            move |ctrl, result| {
                if let Err(err) = result {
                    ctrl.show_error("切换订阅失败", &err);
                }
                ctrl.refresh_subscriptions();
                ctrl.refresh_home();
                if ctrl.active_page() == 1 {
                    ctrl.refresh_nodes();
                }
            },
        );
    }

    pub fn update_subscription(self: &Rc<Self>, id: String) {
        if self.jobs.get() > 0 {
            return;
        }
        self.clear_sub_update_feedback();
        *self.updating_sub.borrow_mut() = Some(id.clone());
        self.refresh_subscriptions();

        let service = self.service.clone();
        let id_feedback = id.clone();
        self.spawn_job(
            move || service.update_subscription(&id),
            move |ctrl, result| {
                *ctrl.updating_sub.borrow_mut() = None;
                ctrl.refresh_subscriptions();
                ctrl.refresh_home();
                match result {
                    Ok(()) => ctrl.flash_sub_update_feedback(id_feedback, 1),
                    Err(err) => {
                        ctrl.service.log_error(format!("订阅更新失败: {err:#}"));
                        ctrl.show_toast(&format!("更新失败，{err:#}"));
                        ctrl.flash_sub_update_feedback(id_feedback, 2);
                    }
                }
            },
        );
    }

    pub fn update_all_subscriptions(self: &Rc<Self>) {
        if self.jobs.get() > 0 {
            return;
        }
        self.clear_feedback(FeedbackSlot::SubsUpdateAll);
        let service = self.service.clone();
        self.spawn_job(
            move || service.update_all_subscriptions(),
            move |ctrl, result| {
                ctrl.refresh_subscriptions();
                ctrl.refresh_home();
                match result {
                    Ok(_) => ctrl.flash_feedback(FeedbackSlot::SubsUpdateAll, 1),
                    Err(err) => ctrl.flash_feedback_error(
                        FeedbackSlot::SubsUpdateAll,
                        "订阅更新失败",
                        "更新失败",
                        &err,
                    ),
                }
            },
        );
    }

    pub fn delete_subscription(self: &Rc<Self>, id: String) {
        let state = self.service.snapshot();
        let Some(sub) = state.subscriptions.iter().find(|s| s.id == id) else {
            return;
        };
        let state = DialogState {
            open: true,
            title: format!("删除「{}」？", sub.name).into(),
            body: "此操作无法撤销。".into(),
            cancel_label: "取消".into(),
            secondary_label: "".into(),
            primary_label: "删除".into(),
            primary_destructive: true,
            secondary_destructive: false,
        };
        let id_del = id;
        self.show_dialog(
            state,
            Some(Box::new(move |ctrl| {
                let service = ctrl.service.clone();
                let id_inner = id_del.clone();
                ctrl.spawn_job(
                    move || service.delete_resource("subscriptions", &id_inner),
                    move |ctrl, result| {
                        match result {
                            Ok(()) => ctrl.show_toast("已删除"),
                            Err(err) => ctrl.show_error("删除失败", &err),
                        }
                        ctrl.refresh_subscriptions();
                        ctrl.refresh_home();
                    },
                );
            })),
            None,
            None,
        );
    }

    pub fn open_sub_editor(self: &Rc<Self>, id: String) {
        let Some(win) = self.window() else { return };
        let state = self.service.snapshot();
        let Some(sub) = state.subscriptions.iter().find(|s| s.id == id) else {
            return;
        };
        self.clear_editor_feedback();
        self.editors.borrow_mut().sub_original = Some(model::Subscription {
            id: sub.id.clone(),
            name: sub.name.clone(),
            source: sub.source.clone(),
            auto_update: sub.auto_update,
            update_interval_minutes: sub.update_interval_minutes,
            ..Default::default()
        });
        win.set_sub_editor(SubEditorState {
            open: true,
            id: sub.id.as_str().into(),
            name: sub.name.as_str().into(),
            source: sub.source.as_str().into(),
            auto_update: sub.auto_update,
            interval_minutes: sub.update_interval_minutes.to_string().into(),
            busy: false,
            save_feedback: 0,
        });
    }

    pub fn sub_editor_pick_file(self: &Rc<Self>) {
        Service::executor().spawn_blocking(move || {
            let picked = rfd::FileDialog::new()
                .set_title("选择本地订阅文件")
                .pick_file();
            if let Some(path) = picked {
                let text = path.to_string_lossy().to_string();
                Self::invoke_on_ui(move |ctrl| {
                    if let Some(win) = ctrl.window() {
                        let mut st = win.get_sub_editor();
                        st.source = text.into();
                        win.set_sub_editor(st);
                    }
                });
            }
        });
    }

    pub fn sub_editor_open_nodes(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let id = win.get_sub_editor().id.to_string();
        let state = self.service.snapshot();
        let Some(sub) = state.subscriptions.iter().find(|s| s.id == id) else {
            return;
        };
        let text = model::pretty(&sub.nodes);
        let title = format!("{} · 节点", sub.name);
        self.clear_editor_feedback();
        self.editors.borrow_mut().code_target =
            Some(CodeEditorTarget::SubscriptionNodes(sub.clone()));
        win.set_code_editor(CodeEditorState {
            open: true,
            title: title.into(),
            subtitle: "编辑内容".into(),
            hint: "".into(),
            text: text.into(),
            loading: false,
            read_only: false,
            busy: false,
            save_feedback: 0,
        });
    }

    pub fn submit_sub_editor(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_sub_editor();
        if st.busy {
            return;
        }
        let Some(original) = self.editors.borrow().sub_original.clone() else {
            return;
        };
        let validated = (|| -> anyhow::Result<model::Subscription> {
            let name = st.name.trim();
            ensure!(!name.is_empty(), "请填写订阅名称");
            let source = st.source.trim();
            if source.contains("://") {
                let parsed = subscription::import_input(source)?;
                ensure!(!parsed.source.is_empty(), "这里需要订阅地址");
            }
            let mut next = model::Subscription {
                name: name.to_owned(),
                source: source.to_owned(),
                auto_update: !source.is_empty() && st.auto_update,
                update_interval_minutes: original.update_interval_minutes,
                ..Default::default()
            };
            if next.auto_update {
                next.update_interval_minutes = st
                    .interval_minutes
                    .trim()
                    .parse()
                    .context("更新间隔须为整数分钟")?;
                ensure!(
                    (1..=model::UPDATE_INTERVAL_MAX_MINUTES)
                        .contains(&next.update_interval_minutes),
                    "更新间隔须在 1 到 {} 分钟之间",
                    model::UPDATE_INTERVAL_MAX_MINUTES
                );
            }
            Ok(next)
        })();

        let next = match validated {
            Ok(next) => next,
            Err(err) => {
                self.flash_sub_editor_error(&err);
                return;
            }
        };

        self.clear_editor_feedback();
        st.busy = true;
        st.save_feedback = 0;
        win.set_sub_editor(st);

        let service = self.service.clone();
        self.spawn_job(
            move || service.save_subscription(&original, next),
            move |ctrl, result| {
                let Some(win) = ctrl.window() else { return };
                match result {
                    Ok(()) => {
                        let mut st = win.get_sub_editor();
                        st.busy = true;
                        st.save_feedback = 1;
                        win.set_sub_editor(st);
                        ctrl.refresh_subscriptions();
                        ctrl.refresh_home();
                        ctrl.schedule_editor_feedback(Duration::from_millis(650), |ctrl| {
                            if let Some(win) = ctrl.window() {
                                let mut st = win.get_sub_editor();
                                st.open = false;
                                st.busy = false;
                                st.save_feedback = 0;
                                win.set_sub_editor(st);
                            }
                            ctrl.editors.borrow_mut().sub_original = None;
                        });
                    }
                    Err(err) => ctrl.flash_sub_editor_error(&err),
                }
            },
        );
    }

    fn flash_sub_editor_error(self: &Rc<Self>, err: &anyhow::Error) {
        self.service.log_error(format!("保存订阅失败: {err:#}"));
        self.show_toast(&format!("保存失败，{err:#}"));
        if let Some(win) = self.window() {
            let mut st = win.get_sub_editor();
            st.busy = false;
            st.save_feedback = 2;
            win.set_sub_editor(st);
            self.schedule_editor_feedback(Duration::from_millis(1500), |ctrl| {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_sub_editor();
                    if st.open && st.save_feedback == 2 {
                        st.save_feedback = 0;
                        win.set_sub_editor(st);
                    }
                }
            });
        }
    }
}

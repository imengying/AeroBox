use super::{AppController, DialogState, FeedbackSlot, SettingsData, format};
use aerobox_for_linux::{engine::Service, model::Settings};
use anyhow::Context;
use std::{process::Command, rc::Rc};

fn run_opener(command: &mut Command) -> anyhow::Result<()> {
    let status = command.status().context("无法启动 xdg-open")?;
    anyhow::ensure!(status.success(), "xdg-open 打开目录失败（{status}）");
    Ok(())
}

#[derive(Default)]
pub struct SettingsState {
    pub baseline: Option<Settings>,
}

impl AppController {
    pub fn refresh_settings(&self) {
        let Some(win) = self.window() else { return };
        let settings = self.service.settings();
        self.settings.borrow_mut().baseline = Some(settings.clone());
        self.apply_theme_and_font(settings.theme, settings.font_size);

        let version = option_env!("AEROBOX_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        win.set_settings_form(SettingsData {
            theme_index: format::theme_to_index(settings.theme),
            font_size_index: format::font_pt_to_index(settings.font_size),
            system_proxy: settings.system_proxy,
            ipv6: settings.ipv6,
            bypass_lan: settings.bypass_lan,
            sniff: settings.sniff,
            tun_mtu: settings.tun_mtu.to_string().into(),
            direct_dns: settings.direct_dns.into(),
            remote_dns: settings.remote_dns.into(),
            dns_hijack: settings.dns_hijack,
            dns_cache: settings.dns_cache,
            auto_detect_ip: settings.auto_detect_ip,
            test_url: settings.test_url.into(),
            test_timeout: settings.test_timeout.to_string().into(),
            log_level_index: format::log_level_to_index(settings.log_level),
            config_dir: self.service.dir().display().to_string().into(),
            version_text: version.into(),
            busy: false,
            busy_label: "".into(),
        });
        win.set_settings_dirty(false);
        self.clear_feedback(FeedbackSlot::SettingsSave);
    }

    pub fn settings_dirty(&self) -> bool {
        let Some(win) = self.window() else {
            return false;
        };
        let Some(base) = self.settings.borrow().baseline.clone() else {
            return false;
        };
        let form = win.get_settings_form();
        form.theme_index != format::theme_to_index(base.theme)
            || form.font_size_index != format::font_pt_to_index(base.font_size)
            || form.system_proxy != base.system_proxy
            || form.ipv6 != base.ipv6
            || form.bypass_lan != base.bypass_lan
            || form.sniff != base.sniff
            || form.tun_mtu.trim() != base.tun_mtu.to_string()
            || form.direct_dns.trim() != base.direct_dns
            || form.remote_dns.trim() != base.remote_dns
            || form.dns_hijack != base.dns_hijack
            || form.dns_cache != base.dns_cache
            || form.auto_detect_ip != base.auto_detect_ip
            || form.test_url.trim() != base.test_url
            || form.test_timeout.trim() != base.test_timeout.to_string()
            || form.log_level_index != format::log_level_to_index(base.log_level)
    }

    pub fn update_settings_dirty_flag(&self) {
        let Some(win) = self.window() else { return };
        self.clear_feedback(FeedbackSlot::SettingsSave);
        let dirty = self.settings_dirty();
        if win.get_settings_dirty() != dirty {
            win.set_settings_dirty(dirty);
        }
    }

    pub fn revert_settings_preview(&self) {
        if let Some(base) = self.settings.borrow().baseline.clone() {
            self.apply_theme_and_font(base.theme, base.font_size);
        }
    }

    fn build_settings_from_form(&self, form: &SettingsData) -> anyhow::Result<Settings> {
        let live = self.service.settings();
        let tun_mtu: u32 = form
            .tun_mtu
            .trim()
            .parse()
            .context("MTU 必须是 576 到 9000 之间的整数")?;
        let test_timeout: u32 = form
            .test_timeout
            .trim()
            .parse()
            .context("测速超时必须是 500 到 60000 之间的整数")?;
        let next = Settings {
            theme: format::index_to_theme(form.theme_index),
            font_size: format::index_to_font_pt(form.font_size_index),
            active_subscription: live.active_subscription,
            system_proxy: form.system_proxy,
            routing_mode: live.routing_mode,
            ipv6: form.ipv6,
            tun_enabled: live.tun_enabled,
            tun_mtu,
            sniff: form.sniff,
            dns_hijack: form.dns_hijack,
            dns_cache: form.dns_cache,
            direct_dns: form.direct_dns.trim().to_owned(),
            remote_dns: form.remote_dns.trim().to_owned(),
            bypass_lan: form.bypass_lan,
            auto_detect_ip: form.auto_detect_ip,
            log_level: format::index_to_log_level(form.log_level_index),
            test_url: form.test_url.trim().to_owned(),
            test_timeout,
        };
        next.validate()?;
        Ok(next)
    }

    pub fn save_settings(self: &Rc<Self>, after: Option<super::DialogAction>) {
        let Some(win) = self.window() else { return };
        let Some(previous) = self.settings.borrow().baseline.clone() else {
            return;
        };
        let mut form = win.get_settings_form();
        if form.busy {
            return;
        }
        self.clear_feedback(FeedbackSlot::SettingsSave);
        let next = match self.build_settings_from_form(&form) {
            Ok(v) => v,
            Err(err) => {
                self.flash_feedback_error(FeedbackSlot::SettingsSave, "设置无效", "", &err);
                return;
            }
        };
        form.busy = true;
        form.busy_label = "保存中…".into();
        win.set_settings_form(form);

        let service = self.service.clone();
        self.spawn_job(
            move || service.apply_settings_form(previous, next),
            move |ctrl, result| match result {
                Ok(()) => {
                    ctrl.refresh_settings();
                    ctrl.refresh_home();
                    if let Some(after) = after {
                        after(ctrl);
                    } else {
                        ctrl.flash_feedback(FeedbackSlot::SettingsSave, 1);
                    }
                }
                Err(err) => {
                    if let Some(win) = ctrl.window() {
                        let mut form = win.get_settings_form();
                        form.busy = false;
                        form.busy_label = "".into();
                        win.set_settings_form(form);
                    }
                    ctrl.flash_feedback_error(
                        FeedbackSlot::SettingsSave,
                        "保存失败",
                        "保存失败",
                        &err,
                    );
                }
            },
        );
    }

    pub fn confirm_unsaved_settings(
        self: &Rc<Self>,
        action_label: Option<&str>,
        proceed: super::DialogAction,
    ) {
        if self.active_page() != 6 || !self.settings_dirty() {
            proceed(self.clone());
            return;
        }
        let proceed_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(proceed)));
        let proceed_discard = proceed_cell.clone();
        let proceed_save = proceed_cell;

        let state = if let Some(action) = action_label {
            DialogState {
                open: true,
                title: "有未保存的更改".into(),
                body: format!("保存当前设置后{action}，或放弃未保存的修改。").into(),
                cancel_label: "取消".into(),
                secondary_label: "放弃并继续".into(),
                primary_label: "保存并继续".into(),
                primary_destructive: false,
                secondary_destructive: true,
            }
        } else {
            DialogState {
                open: true,
                title: "保存设置更改？".into(),
                body: "当前设置尚未保存。保存后离开，或放弃本次修改。".into(),
                cancel_label: "继续编辑".into(),
                secondary_label: "放弃更改".into(),
                primary_label: "保存并离开".into(),
                primary_destructive: false,
                secondary_destructive: true,
            }
        };

        self.show_dialog(
            state,
            Some(Box::new(move |ctrl| {
                let next = proceed_save.lock().unwrap().take();
                ctrl.save_settings(next);
            })),
            Some(Box::new(move |ctrl| {
                ctrl.revert_settings_preview();
                ctrl.refresh_settings();
                if let Some(next) = proceed_discard.lock().unwrap().take() {
                    next(ctrl);
                }
            })),
            None,
        );
    }

    pub fn run_diagnostics(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut form = win.get_settings_form();
        if form.busy {
            return;
        }
        self.clear_feedback(FeedbackSlot::SettingsDiagnostics);
        form.busy = true;
        form.busy_label = "检测中…".into();
        win.set_settings_form(form);

        let service = self.service.clone();
        self.spawn_job(
            move || service.diagnose_connection(),
            move |ctrl, result| {
                if let Some(win) = ctrl.window() {
                    let mut form = win.get_settings_form();
                    form.busy = false;
                    form.busy_label = "".into();
                    win.set_settings_form(form);
                }
                match result {
                    Ok(report) => {
                        let version =
                            option_env!("AEROBOX_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
                        let body = format!("AeroBox {version}\n\n{report}");
                        let body_copy = body.clone();
                        ctrl.show_dialog(
                            DialogState {
                                open: true,
                                title: "连接诊断".into(),
                                body: body.into(),
                                cancel_label: "关闭".into(),
                                secondary_label: "".into(),
                                primary_label: "复制结果".into(),
                                primary_destructive: false,
                                secondary_destructive: false,
                            },
                            Some(Box::new(move |ctrl| {
                                match super::copy_to_clipboard(&body_copy) {
                                    Ok(()) => ctrl.show_toast("诊断结果已复制"),
                                    Err(err) => {
                                        ctrl.service.log_error(format!("复制失败: {err:#}"));
                                        ctrl.show_toast(&format!("复制失败，{err:#}"));
                                    }
                                }
                            })),
                            None,
                            None,
                        );
                    }
                    Err(err) => ctrl.flash_feedback_error(
                        FeedbackSlot::SettingsDiagnostics,
                        "连接诊断失败",
                        "诊断失败",
                        &err,
                    ),
                }
            },
        );
    }

    pub fn open_config_dir(&self) {
        self.clear_feedback(FeedbackSlot::SettingsOpenDir);
        let dir = self.service.dir();
        Service::executor().spawn_blocking(move || {
            let result = run_opener(Command::new("xdg-open").arg(dir));
            Self::invoke_on_ui(move |ctrl| match result {
                Ok(()) => ctrl.flash_feedback(FeedbackSlot::SettingsOpenDir, 1),
                Err(err) => ctrl.flash_feedback_error(
                    FeedbackSlot::SettingsOpenDir,
                    "打开目录失败",
                    "",
                    &err,
                ),
            });
        });
    }

    pub fn export_backup(self: &Rc<Self>) {
        self.confirm_unsaved_settings(
            Some("导出备份"),
            Box::new(|ctrl| {
                ctrl.clear_feedback(FeedbackSlot::SettingsExportBackup);
                let service = ctrl.service.clone();
                Service::executor().spawn_blocking(move || {
                    let picked = rfd::FileDialog::new()
                        .set_title("导出 AeroBox 备份")
                        .set_file_name("AeroBox-backup.json")
                        .save_file();
                    if let Some(path) = picked {
                        let res = service.export_backup(&path);
                        Self::invoke_on_ui(move |ctrl| match res {
                            Ok(()) => ctrl.flash_feedback(FeedbackSlot::SettingsExportBackup, 1),
                            Err(err) => ctrl.flash_feedback_error(
                                FeedbackSlot::SettingsExportBackup,
                                "导出备份失败",
                                "导出失败",
                                &err,
                            ),
                        });
                    }
                });
            }),
        );
    }

    pub fn restore_backup(self: &Rc<Self>) {
        self.confirm_unsaved_settings(
            Some("恢复备份"),
            Box::new(|ctrl| {
                ctrl.show_dialog(
                    DialogState {
                        open: true,
                        title: "恢复备份？".into(),
                        body: "合并订阅和规则，替换当前设置。窗口大小保持不变。".into(),
                        cancel_label: "取消".into(),
                        secondary_label: "".into(),
                        primary_label: "选择备份".into(),
                        primary_destructive: false,
                        secondary_destructive: false,
                    },
                    Some(Box::new(|ctrl| {
                        ctrl.clear_feedback(FeedbackSlot::SettingsRestoreBackup);
                        let service = ctrl.service.clone();
                        Service::executor().spawn_blocking(move || {
                            let picked = rfd::FileDialog::new()
                                .set_title("选择 AeroBox 备份")
                                .pick_file();
                            if let Some(path) = picked {
                                let res = service.restore_backup(&path);
                                Self::invoke_on_ui(move |ctrl| match res {
                                    Ok(_) => {
                                        ctrl.refresh_settings();
                                        ctrl.refresh_home();
                                        ctrl.flash_feedback(FeedbackSlot::SettingsRestoreBackup, 1);
                                    }
                                    Err(err) => ctrl.flash_feedback_error(
                                        FeedbackSlot::SettingsRestoreBackup,
                                        "恢复备份失败",
                                        "恢复失败",
                                        &err,
                                    ),
                                });
                            }
                        });
                    })),
                    None,
                    None,
                );
            }),
        );
    }

    pub fn reset_settings(self: &Rc<Self>) {
        self.confirm_unsaved_settings(
            Some("恢复默认设置"),
            Box::new(|ctrl| {
                ctrl.show_dialog(
                    DialogState {
                        open: true,
                        title: "恢复默认设置？".into(),
                        body: "恢复默认设置，保留订阅、节点和规则。".into(),
                        cancel_label: "取消".into(),
                        secondary_label: "".into(),
                        primary_label: "恢复默认".into(),
                        primary_destructive: true,
                        secondary_destructive: false,
                    },
                    Some(Box::new(|ctrl| {
                        ctrl.clear_feedback(FeedbackSlot::SettingsReset);
                        let Some(previous) = ctrl.settings.borrow().baseline.clone() else {
                            return;
                        };
                        let service = ctrl.service.clone();
                        ctrl.spawn_job(
                            move || service.reset_settings(previous),
                            move |ctrl, result| match result {
                                Ok(()) => {
                                    ctrl.refresh_settings();
                                    ctrl.refresh_home();
                                    ctrl.flash_feedback(FeedbackSlot::SettingsReset, 1);
                                }
                                Err(err) => {
                                    ctrl.revert_settings_preview();
                                    ctrl.flash_feedback_error(
                                        FeedbackSlot::SettingsReset,
                                        "重置设置失败",
                                        "重置失败",
                                        &err,
                                    );
                                }
                            },
                        );
                    })),
                    None,
                    None,
                );
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_directory_requires_successful_exit() {
        run_opener(&mut Command::new("true")).unwrap();
        assert!(run_opener(&mut Command::new("false")).is_err());
    }
}

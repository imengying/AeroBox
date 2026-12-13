use crate::ui::RecoveryWindow;
use aerobox_for_linux::{model, platform};
use anyhow::Result;
use slint::ComponentHandle;
use std::{cell::RefCell, path::PathBuf, rc::Rc};

pub fn recover_store(dir: Option<PathBuf>, error: anyhow::Error) -> Result<Option<model::Store>> {
    super::init_desktop_backend(560, 440)?;
    let location = dir
        .clone()
        .or_else(|| model::config_home().ok().map(|p| p.join("AeroBoxForLinux")))
        .map(|p| p.join("state.json").display().to_string())
        .unwrap_or_else(|| "state.json".into());
    let body =
        format!("{error:#}\n\n位置：{location}\n\n重置会备份当前数据，重新建立订阅、规则和设置。");

    let window = RecoveryWindow::new().map_err(|e| anyhow::anyhow!("创建恢复窗口失败：{e}"))?;
    let theme = window.global::<crate::ui::Theme>();
    theme.set_system_font_px(platform::system_font_px());
    let is_dark = i_slint_core::context::with_existing_context(|ctx| {
        ctx.color_scheme(None) == i_slint_core::items::ColorScheme::Dark
    })
    .unwrap_or(false);
    theme.set_system_dark(is_dark);
    window.set_body_text(body.into());

    let result: Rc<RefCell<Option<model::Store>>> = Rc::new(RefCell::new(None));

    {
        let weak_hdr = window.as_weak();
        let weak_ctrl = window.as_weak();
        super::install_titlebar_drag_hook(
            window.window(),
            move || {
                weak_hdr
                    .upgrade()
                    .map_or(40.0, |w| w.global::<crate::ui::Theme>().get_header_h())
            },
            move || {
                let s = weak_ctrl
                    .upgrade()
                    .map_or(1.0, |w| w.global::<crate::ui::Theme>().get_scale());
                48.0 * s
            },
            || true,
            || {},
        );
    }

    let weak_exit = window.as_weak();
    window.on_exit_clicked(move || {
        if let Some(w) = weak_exit.upgrade() {
            let _ = w.hide();
        }
    });

    let weak_reset = window.as_weak();
    let result_reset = result.clone();
    window.on_reset_clicked(move || match model::Store::reset(dir.clone()) {
        Ok((store, backup)) => {
            if let Some(backup) = backup {
                eprintln!("已将损坏的数据备份至：{}", backup.display());
            }
            *result_reset.borrow_mut() = Some(store);
            if let Some(w) = weak_reset.upgrade() {
                let _ = w.hide();
            }
        }
        Err(err) => {
            if let Some(w) = weak_reset.upgrade() {
                w.set_error_text(format!("重置失败：{err:#}").into());
            }
        }
    });

    window
        .run()
        .map_err(|e| anyhow::anyhow!("运行恢复窗口失败：{e}"))?;
    let store = result.borrow_mut().take();
    Ok(store)
}

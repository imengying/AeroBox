use super::{AppController, FeedbackSlot};
use aerobox_for_linux::{engine::Service, model};
use std::rc::Rc;

impl AppController {
    pub fn refresh_logs(&self, force: bool) {
        let Some(win) = self.window() else { return };
        let rev = self.service.logs_revision();
        if !force && rev == self.logs_rev.get() {
            return;
        }
        self.logs_rev.set(rev);
        win.set_logs_text(self.service.logs().into());
    }

    pub fn copy_logs(&self) {
        self.clear_feedback(FeedbackSlot::LogsCopy);
        let text = self.service.logs();
        match super::copy_to_clipboard(&text) {
            Ok(()) => self.flash_feedback(FeedbackSlot::LogsCopy, 1),
            Err(err) => {
                self.flash_feedback_error(FeedbackSlot::LogsCopy, "复制日志失败", "复制失败", &err)
            }
        }
    }

    pub fn export_logs(self: &Rc<Self>) {
        self.clear_feedback(FeedbackSlot::LogsExport);
        let text = self.service.logs();
        Service::executor().spawn_blocking(move || {
            let picked = rfd::FileDialog::new()
                .set_title("保存日志")
                .set_file_name("AeroBox.log")
                .save_file();
            if let Some(path) = picked {
                let res = model::atomic_write(&path, text.as_bytes(), 0o600);
                Self::invoke_on_ui(move |ctrl| match res {
                    Ok(()) => ctrl.flash_feedback(FeedbackSlot::LogsExport, 1),
                    Err(err) => ctrl.flash_feedback_error(
                        FeedbackSlot::LogsExport,
                        "导出日志失败",
                        "导出失败",
                        &err,
                    ),
                });
            }
        });
    }

    pub fn clear_logs(&self) {
        self.service.clear_logs();
        self.refresh_logs(true);
        self.flash_feedback(FeedbackSlot::LogsClear, 1);
    }
}

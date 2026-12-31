use super::*;

impl Service {
    pub fn apply_settings(&self, settings: Settings) -> Result<()> {
        settings.validate()?;
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        candidate.settings = settings;
        self.commit_state(&before, candidate)
    }

    pub fn apply_settings_form(&self, previous: Settings, settings: Settings) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        self.apply_settings_form_locked(previous, settings)
    }

    pub(super) fn apply_settings_form_locked(
        &self,
        previous: Settings,
        settings: Settings,
    ) -> Result<()> {
        settings.validate()?;
        let before = self.snapshot();
        ensure!(
            before.settings == previous,
            "其他操作已更改设置，请重新打开设置页后再保存"
        );
        let mut candidate = (*before).clone();
        candidate.settings = settings;
        self.commit_state(&before, candidate)
    }

    pub fn reset_settings(&self, previous: Settings) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        self.reset_settings_locked(previous)
    }

    pub(super) fn reset_settings_locked(&self, previous: Settings) -> Result<()> {
        let before = self.snapshot();
        ensure!(
            before.settings == previous,
            "其他操作已更改设置，请重新打开设置页后再保存"
        );
        let mut candidate = (*before).clone();
        candidate.settings = Settings {
            // These describe the local desktop and the live resource selection,
            // not preference defaults. Resources themselves remain untouched.
            active_subscription: before.settings.active_subscription.clone(),
            routing_mode: before.settings.routing_mode,
            ..Settings::default()
        };
        self.commit_state(&before, candidate)
    }
}

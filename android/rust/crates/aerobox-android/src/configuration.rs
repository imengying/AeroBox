use crate::{AndroidRuntime, TunOptions, tun};
use serde_json::Value;
use shoes::{config::Config, embedding::EmbeddedCore};
use std::{io, path::Path};

impl AndroidRuntime {
    /// The app supplies its no-backup directory once at initialization. Resolve
    /// Android's /data/user/0 alias here, before the core's no-follow traversal.
    pub fn set_storage_directory(&self, directory: &Path) -> io::Result<()> {
        if !directory.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "core storage must be absolute",
            ));
        }
        std::fs::create_dir_all(directory)?;
        let directory = directory.canonicalize()?;
        if let Err(directory) = self.storage_directory.set(directory) {
            if self.storage_directory.get() != Some(&directory) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "core storage is already initialized",
                ));
            }
        }
        Ok(())
    }

    fn prepare_storage(&self, value: &mut Value) -> io::Result<()> {
        if let Some(cache) = value.pointer_mut("/experimental/cache_file") {
            if cache["enabled"] == true && cache.get("path").is_none() {
                let directory = self.storage_directory.get().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a private storage directory is required for cached rules",
                    )
                })?;
                // Explicit paths remain untouched and undergo the core's
                // normal no-follow and private-directory checks.
                cache["path"] = serde_json::to_value(directory.join("cache"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn parse_config(
        &self,
        mut value: Value,
        tun_fd: Option<i32>,
    ) -> io::Result<Vec<Config>> {
        self.prepare_storage(&mut value)?;
        let value = aerobox_config::normalize_value(value, tun_fd).map_err(io::Error::other)?;
        let configs: Vec<Config> = serde_json::from_value(value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if let Some(fd) = tun_fd {
            let count = configs
                .iter()
                .filter(|config| matches!(config, Config::TunServer(_)))
                .count();
            if fd < 0 || count != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a supplied TUN descriptor requires a nonnegative fd and exactly one TUN entry",
                ));
            }
        }
        Ok(configs)
    }

    /// Only derive interface settings here: the caller already checked the
    /// document, and start performs the final runtime compilation with its fd.
    pub fn tun_options(json: &str) -> io::Result<TunOptions> {
        tun::options(&serde_json::from_str(json)?)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an Android TUN inbound is required",
            )
        })
    }

    pub fn check(&self, json: &str) -> io::Result<()> {
        self.check_details(json).map(|_| ())
    }

    pub fn check_details(&self, json: &str) -> io::Result<Value> {
        self.check_call_context()?;
        let mut value: Value = serde_json::from_str(json).map_err(io::Error::other)?;
        // The same interface validation serves offline node/config checks and
        // the live VpnService handoff; no Android-side IP parser is needed.
        let tun = tun::options(&value)?;
        let mut requires_tun = false;
        if let Some(inbounds) = value.get_mut("inbounds").and_then(Value::as_array_mut) {
            for inbound in inbounds {
                if inbound["type"] == "tun" && inbound.get("device_fd").is_none() {
                    // Checking compiles this copy without opening the placeholder.
                    inbound["device_fd"] = 0.into();
                    requires_tun = true;
                }
            }
        }
        let configs = self.parse_config(value, None)?;
        let deferred = self
            .executor
            .block_on(EmbeddedCore::check_document(configs))?;
        Ok(
            serde_json::json!({"deferredRemoteRules": deferred, "requiresTunDescriptor": requires_tun, "tun": tun}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{os::unix::fs::symlink, time::SystemTime};

    #[test]
    fn checks_resolve_android_storage_alias_but_preserve_explicit_paths() {
        let root = std::env::temp_dir().join(format!(
            "aerobox-storage-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("private")).unwrap();
        let _cleanup = std::mem::DropGuard::new(root.clone(), |root| {
            let _ = std::fs::remove_dir_all(root);
        });
        symlink(root.join("private"), root.join("alias")).unwrap();
        let runtime = AndroidRuntime::new().unwrap();
        let mut doc = json!({"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},
            "experimental":{"cache_file":{"enabled":true}}});
        assert!(
            runtime
                .check_details(&doc.to_string())
                .unwrap_err()
                .to_string()
                .contains("private storage")
        );
        runtime.set_storage_directory(&root.join("alias")).unwrap();
        let report = runtime.check_details(&doc.to_string()).unwrap();
        assert_eq!(report["requiresTunDescriptor"], false);
        let configs =
            serde_json::to_value(runtime.parse_config(doc.clone(), None).unwrap()).unwrap();
        let cache = configs
            .as_array()
            .unwrap()
            .iter()
            .find_map(|config| config.pointer("/global_settings/rule_cache_dir"))
            .unwrap();
        assert_eq!(cache, root.join("private/cache.rules").to_str().unwrap());

        // Explicit paths must not be rewritten through the trusted app root.
        let explicit = root.join("alias/explicit-cache");
        doc["experimental"]["cache_file"]["path"] = json!(explicit);
        let configs =
            serde_json::to_value(runtime.parse_config(doc.clone(), None).unwrap()).unwrap();
        let cache = configs
            .as_array()
            .unwrap()
            .iter()
            .find_map(|config| config.pointer("/global_settings/rule_cache_dir"))
            .unwrap();
        assert_eq!(
            cache.as_str().unwrap(),
            format!("{}.rules", explicit.display())
        );
        doc["experimental"]["cache_file"]["path"] = json!("relative/cache");
        assert!(runtime.check_details(&doc.to_string()).is_err());
        runtime
            .set_storage_directory(&root.join("private"))
            .unwrap();
        assert!(
            runtime
                .set_storage_directory(&root.join("different"))
                .is_err()
        );
    }
}

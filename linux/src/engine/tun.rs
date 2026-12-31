//! TUN privilege recovery, polkit authorization, exit-IP probing, and connection diagnostics
//! for [`Service`].

use std::{
    fs,
    mem::DropGuard,
    process::Command,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use crate::{model::Settings, network, platform, runtime};

use super::Service;

impl Service {
    pub fn recover_tun_state(&self) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        // Startup recovery can finish after the user has already started a session.
        if self.running.lock().unwrap().session.is_some() || !self.tun_available()? {
            return Ok(());
        }
        let directory = self.network_state_dir();
        runtime::executor()
            .block_on(crate::net::platform::desktop::linux::cleanup_in(&directory))
            .with_context(|| format!("恢复虚拟网卡状态失败（{}）", directory.display()))
    }

    pub fn network_info_updates(
        &self,
        progress: impl Fn(&network::NetworkInfo),
    ) -> Result<network::NetworkInfo> {
        let generation = self.status().generation;
        let revision = self.subscription_revision();
        let settings = self.settings();
        let client = network::exit_client(self.download_proxy_port())?;
        let info = network::detect(client, settings.ipv6, |info| {
            if self.status().generation == generation && self.subscription_revision() == revision {
                progress(info);
            }
        })?;
        ensure!(
            self.status().generation == generation && self.subscription_revision() == revision,
            "连接已变化，请重新检测"
        );
        Ok(info)
    }

    pub fn diagnose_connection(&self) -> Result<String> {
        let generation = self.status().generation.context("请先启动连接")?;
        let prepared = self.running_config()?;
        let server = format!("127.0.0.1:{}", self.local_port);
        let reachable =
            std::net::TcpStream::connect_timeout(&server.parse()?, Duration::from_secs(2)).is_ok();
        let mut lines = vec![
            format!(
                "本地入口：{}",
                if reachable {
                    "可连接"
                } else {
                    "连接失败"
                }
            ),
            format!("出站模式：{}", prepared.settings.routing_mode),
            format!(
                "系统代理：{}",
                if platform::verify_proxy(self.local_port)? {
                    "已指向 AeroBox"
                } else {
                    "未指向 AeroBox"
                }
            ),
        ];
        let client = self.client_with_timeout(Duration::from_secs(10))?;
        for (name, url) in [
            ("HTTP", "http://www.gstatic.com/generate_204"),
            ("HTTPS", prepared.settings.test_url.as_str()),
        ] {
            let start = Instant::now();
            let result = client
                .get(url)
                .send()
                .and_then(reqwest::blocking::Response::error_for_status);
            lines.push(match result {
                Ok(response) => format!(
                    "{name}：成功（{}，{} ms）",
                    response.status(),
                    start.elapsed().as_millis()
                ),
                Err(e) => format!("{name}：{}", network::request_failure(&e)),
            });
        }
        ensure!(
            self.status().generation == Some(generation),
            "检测期间连接已变化，请重试"
        );
        Ok(lines.join("\n"))
    }

    pub fn memory_usage(&self) -> network::MemoryUsage {
        network::memory_usage()
    }

    pub(super) fn ensure_tun_available(&self, settings: &Settings) -> Result<()> {
        if settings.tun_enabled {
            ensure!(
                self.tun_available()?,
                "虚拟网卡需要网络管理权限，请从首页启用并授权"
            );
        }
        Ok(())
    }

    pub fn tun_available(&self) -> Result<bool> {
        Ok(crate::privileges::available()?)
    }

    pub fn authorize_tun(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let executable = std::env::current_exe()?.canonicalize()?;
        let metadata = fs::metadata(&executable)?;
        ensure!(
            metadata.is_file() && metadata.mode() & 0o022 == 0,
            "应用文件不能由其他用户修改"
        );
        if let Some(parent) = executable.parent() {
            let parent_meta = fs::metadata(parent)?;
            ensure!(
                parent_meta.mode() & 0o022 == 0,
                "应用所在目录不能由其他用户修改"
            );
        }
        let pkexec = crate::net::platform::desktop::linux::command::executable("pkexec")
            .context("请先安装 polkit 授权工具")?;
        let setcap = crate::net::platform::desktop::linux::command::executable("setcap")
            .context("请先安装 libcap 工具")?;
        self.wait_for_authorization(
            Command::new(pkexec)
                .arg(setcap)
                .arg("cap_net_admin,cap_net_raw+ep")
                .arg(&executable),
        )?;
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        crate::privileges::activate_desktop().context("启动网络权限助手失败")?;
        Ok(())
    }

    pub(super) fn wait_for_authorization(&self, command: &mut Command) -> Result<()> {
        let _operation = self.authorization_operation.lock().unwrap();
        {
            let mut child = self.authorization.lock().unwrap();
            ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
            *child = Some(command.spawn().context("无法启动权限授权")?);
        }
        let _cleanup = DropGuard::new((), |()| self.cancel_authorization());
        loop {
            ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
            let status = self
                .authorization
                .lock()
                .unwrap()
                .as_mut()
                .context("虚拟网卡授权已取消")?
                .try_wait()
                .context("无法读取权限授权结果")?;
            if let Some(status) = status {
                ensure!(status.success(), "虚拟网卡授权未完成");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub(super) fn cancel_authorization(&self) {
        let child = self.authorization.lock().unwrap().take();
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn set_tun_enabled(&self, enabled: bool) -> Result<()> {
        let needs_authorization = enabled && !self.tun_available()?;
        self.change_tun(enabled, needs_authorization, || self.authorize_tun())
    }

    pub(super) fn change_tun(
        &self,
        enabled: bool,
        needs_authorization: bool,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        if needs_authorization {
            authorize()?;
        }
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        candidate.settings.tun_enabled = enabled;
        candidate.settings.validate()?;
        self.commit_state(&before, candidate)
    }
}

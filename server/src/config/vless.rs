use super::*;

pub(super) fn vless(
    address: SocketAddr,
    name: Option<String>,
    users: Vec<VlessUser>,
    tls: Option<Tls>,
    decryption: Option<String>,
    directory: &Path,
) -> Result<Config> {
    let first = users.first().context("VLESS 入站至少需要一个用户")?;
    let flow = first.flow.as_deref().unwrap_or("");
    let vision = match flow {
        "" => false,
        "xtls-rprx-vision" => true,
        _ => anyhow::bail!("未知 VLESS flow"),
    };
    let mut ids = Vec::with_capacity(users.len());
    for user in &users {
        ensure!(
            user.flow.as_deref().unwrap_or("") == flow,
            "同一 VLESS 入站的用户需要使用相同的 flow"
        );
        ids.push(user.uuid.to_string());
    }
    let decryption = VlessEncryptionSetting::from(decryption.unwrap_or_default());
    let encrypted = !decryption.is_disabled();
    let mut protocol = ServerProxyConfig::Vless {
        user_id: OneOrSome::Some(ids),
        decryption,
        _invalid_encryption: (),
        vision: vision && encrypted,
        encryption_limits: None,
        udp_enabled: true,
        fallback: None,
    };
    if let Some(tls) = tls {
        if tls.enabled {
            protocol = tls.wrap(protocol, vision && !encrypted, directory)?;
        } else {
            ensure!(
                tls.reality.is_none() && tls.cert_settings_empty() && tls.server_name.is_none(),
                "tls.enabled 为 false 时不能配置 TLS 参数"
            );
            ensure!(!vision || encrypted, "Vision 需要 TLS 或 VLESS decryption");
        }
    } else {
        ensure!(!vision || encrypted, "Vision 需要 TLS 或 VLESS decryption");
    }
    Ok(Config::Server(config::ServerConfig {
        name,
        sniff: false,
        dns_hijack: false,
        bind_location: NetLocation::from_ip_addr(address.ip(), address.port()).into(),
        protocol,
        transport: config::Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: config::direct_allow_rule(),
        dns: None,
    }))
}

impl Tls {
    fn cert_settings_empty(&self) -> bool {
        self.certificate.is_none()
            && self.certificate_path.is_none()
            && self.key.is_none()
            && self.key_path.is_none()
            && self.alpn.is_empty()
    }

    fn wrap(
        self,
        protocol: ServerProxyConfig,
        vision: bool,
        directory: &Path,
    ) -> Result<ServerProxyConfig> {
        if let Some(reality) = &self.reality {
            ensure!(
                reality.enabled && self.cert_settings_empty(),
                "REALITY 需要启用，且单独配置握手参数"
            );
        }
        if let Some(reality) = self.reality {
            let host = &reality.handshake.server;
            let port = reality.handshake.server_port;
            ensure!(port > 0 && !host.is_empty(), "无效的 REALITY 握手地址");
            let dest = match host.parse::<IpAddr>() {
                Ok(ip) => NetLocation::from_ip_addr(ip, port),
                Err(_) => NetLocation::from_str(&dns_name(host)?, Some(port))?,
            };
            let name = dns_name(self.server_name.as_deref().unwrap_or(host))?;
            ensure!(
                reality.short_id.iter().all(|id| id.len() <= 16
                    && id.len() % 2 == 0
                    && id.bytes().all(|b| b.is_ascii_hexdigit())),
                "无效的 REALITY short_id"
            );
            // Preserve REALITY's safe 60s default window when omitted; only explicit "0"
            // disables timestamp checks. Non-zero values must be >= 1s (matching REALITY's
            // 32-bit Unix seconds timestamp granularity).
            let max_time_diff = match reality.max_time_difference {
                None => Some(60_000u64),
                Some(value) if value.0.is_zero() => None,
                Some(value) => {
                    ensure!(
                        value.0 >= std::time::Duration::from_secs(1) && value.0.subsec_nanos() == 0,
                        "max_time_difference 非零值需为至少 1 秒的整秒时长"
                    );
                    Some(
                        u64::try_from(value.0.as_millis())
                            .context("max_time_difference 超出范围")?,
                    )
                }
            };
            let mldsa65_seed = reality
                .mldsa65_seed
                .map(|seed| seed.trim().to_owned())
                .filter(|seed| !seed.is_empty());
            if let Some(seed) = &mldsa65_seed {
                shoes::embedding::decode_reality_mldsa65_seed(seed)
                    .context("无效的 REALITY mldsa65_seed")?;
            }
            let target = RealityServerConfig {
                private_key: reality.private_key,
                dest,
                short_ids: reality.short_id,
                max_time_diff,
                vision,
                protocol,
                mldsa65_seed,
                min_client_version: None,
                max_client_version: None,
                cipher_suites: NoneOrSome::Unspecified,
                dest_client_chain: NoneOrSome::Unspecified,
                override_rules: NoneOrSome::Unspecified,
            };
            return Ok(ServerProxyConfig::Tls {
                reality_targets: [(name, target)].into(),
                tls_targets: Default::default(),
                default_tls_target: None,
                tls_buffer_size: None,
            });
        }
        let cert = pem(
            self.certificate,
            self.certificate_path,
            directory,
            "certificate",
        )?;
        let key = pem(self.key, self.key_path, directory, "key")?;
        let target = TlsServerConfig {
            cert,
            key,
            alpn_protocols: NoneOrSome::Some(self.alpn),
            vision,
            protocol,
            certificate_source: None,
            certificate_binding: None,
            key_exchange_groups: Default::default(),
            client_ca_certs: NoneOrSome::Unspecified,
            client_fingerprints: NoneOrSome::Unspecified,
            override_rules: NoneOrSome::Unspecified,
        };
        let (tls_targets, default_tls_target) = match self.server_name {
            Some(name) => ([(dns_name(&name)?, target)].into(), None),
            None => (Default::default(), Some(Box::new(target))),
        };
        Ok(ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            reality_targets: Default::default(),
            tls_buffer_size: None,
        })
    }
}

fn pem(
    inline: Option<Pem>,
    path: Option<PathBuf>,
    directory: &Path,
    field: &str,
) -> Result<String> {
    let text = match (inline, path) {
        (Some(Pem::Text(text)), None) => text,
        (Some(Pem::Lines(lines)), None) => lines.join("\n"),
        (None, Some(path)) if !path.as_os_str().is_empty() => {
            std::fs::read_to_string(directory.join(path))
                .with_context(|| format!("读取 TLS {field}_path 失败"))?
        }
        _ => anyhow::bail!("tls 需要且只能设置 {field} 或 {field}_path 之一"),
    };
    ensure!(!text.trim().is_empty(), "tls.{field} 不能为空");
    Ok(text)
}

fn dns_name(value: &str) -> Result<String> {
    let name = rustls_pki_types::DnsName::try_from(value).context("无效的 TLS 或 REALITY 域名")?;
    Ok(name.as_ref().to_ascii_lowercase())
}

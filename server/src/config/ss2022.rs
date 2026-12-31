use super::*;

pub(super) fn shadowsocks(
    address: SocketAddr,
    method: &str,
    password: String,
    users: Vec<PasswordUser>,
    network: Option<Network>,
) -> Result<ServerConfig> {
    ensure!(
        matches!(
            method,
            "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
        ),
        "只支持 Shadowsocks 2022 加密方法"
    );
    ensure!(
        !password.contains(':'),
        "服务端 password 需要单个 Base64 密钥"
    );
    let cipher: CipherKind = method
        .parse()
        .map_err(|_| anyhow::anyhow!("无法加载 SS2022 加密方法"))?;
    let mut config = ServerConfig::new(address, password, cipher)
        .map_err(|_| anyhow::anyhow!("SS2022 密钥格式或长度不正确"))?;
    config.set_mode(match network {
        None => Mode::TcpAndUdp,
        Some(Network::Tcp) => Mode::TcpOnly,
        Some(Network::Udp) => Mode::UdpOnly,
    });
    if !users.is_empty() {
        ensure!(
            method != "2022-blake3-chacha20-poly1305",
            "SS2022 多用户需要 AES-GCM"
        );
        let mut manager = ServerUserManager::new();
        for user in users {
            let user = ServerUser::with_encoded_key(user.name, &user.password)
                .map_err(|_| anyhow::anyhow!("无效的 SS2022 用户密钥"))?;
            ensure!(
                user.key().len() == cipher.key_len(),
                "SS2022 用户密钥长度不正确"
            );
            ensure!(
                manager.get_user_by_hash(user.identity_hash()).is_none(),
                "重复的 SS2022 用户密钥"
            );
            manager.add_user(user);
        }
        config.set_user_manager(manager);
    }
    Ok(config)
}

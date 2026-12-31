use super::*;

pub(super) fn tsubasa(
    listen_addrs: Vec<SocketAddr>,
    password: Option<String>,
    users: Vec<PasswordUser>,
    look_site: Option<String>,
    fec: bool,
    pq: bool,
    max_rate: Option<String>,
) -> Result<ts::ServerConfig> {
    let look_site = look_site.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    });
    if let Some(site) = &look_site {
        let (host, port) = site
            .rsplit_once(':')
            .context("Tsubasa look_site 必须为 host:port 格式")?;
        let port: u16 = port.parse().context("无效的 Tsubasa look_site 端口")?;
        ensure!(
            !host.trim().is_empty() && port > 0,
            "无效的 Tsubasa look_site"
        );
    }
    let max_rate = max_rate
        .as_deref()
        .map(parse_tsubasa_rate)
        .transpose()?
        .unwrap_or_default();
    let default_user = password.map(|password| PasswordUser {
        name: "default".into(),
        password,
    });
    let resolved_users: Vec<_> = default_user.into_iter().chain(users).collect();
    ensure!(
        !resolved_users.is_empty(),
        "Tsubasa 入站需要设置 password 或至少一个用户"
    );
    let mut seen = HashSet::with_capacity(resolved_users.len());
    for user in &resolved_users {
        ensure!(
            !user.name.trim().is_empty() && !user.password.trim().is_empty(),
            "Tsubasa 用户的 name 和 password 不能为空"
        );
        ensure!(seen.insert(user.password.as_str()), "Tsubasa 用户密码重复");
    }
    Ok(ts::ServerConfig {
        listen_addrs,
        credentials: resolved_users
            .into_iter()
            .map(|user| ts::ServerCredential::Password(user.password))
            .collect(),
        look_site,
        fec,
        pq,
        max_rate,
    })
}

/// Parses upstream `-max-rate` notation (e.g. `100M` / `100Mbps` = 100 Mbit/s, `10MB` = 10 MB/s,
/// or plain integer bytes/sec) into bytes per second.
pub(super) fn parse_tsubasa_rate(raw: &str) -> Result<u64> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "Tsubasa max_rate 不能为空");
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split].parse().context("无效的 Tsubasa max_rate 数值")?;
    ensure!(num > 0, "Tsubasa max_rate 必须大于 0");
    let unit = s[split..].trim();
    let bytes_per_sec = match unit {
        "" | "B" | "B/s" => Some(num),
        "b" | "bps" | "b/s" => Some(num / 8),
        "KB" | "kB" | "KB/s" => num.checked_mul(1_000),
        "MB" | "MB/s" => num.checked_mul(1_000_000),
        "GB" | "GB/s" => num.checked_mul(1_000_000_000),
        "K" | "k" | "Kbps" | "kbps" | "kbit" => num.checked_mul(1_000).map(|v| v / 8),
        "M" | "m" | "Mbps" | "mbps" | "mbit" => num.checked_mul(1_000_000).map(|v| v / 8),
        "G" | "g" | "Gbps" | "gbps" | "gbit" => num.checked_mul(1_000_000_000).map(|v| v / 8),
        _ => anyhow::bail!("无效的 Tsubasa max_rate 单位: {unit}"),
    }
    .context("Tsubasa max_rate 溢出")?;
    ensure!(bytes_per_sec > 0, "Tsubasa max_rate 必须大于 0");
    Ok(bytes_per_sec)
}

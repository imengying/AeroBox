use aerobox_for_linux::model;
use anyhow::{Context, Result, bail, ensure};
use chrono::{Local, TimeZone};
use serde_json::{Value, json};

pub fn bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = value as f64;
    let mut idx = 0;
    while size >= 1024.0 && idx + 1 < UNITS.len() {
        size /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{value} B")
    } else if size >= 100.0 {
        format!("{size:.0} {}", UNITS[idx])
    } else if size >= 10.0 {
        format!("{size:.1} {}", UNITS[idx])
    } else {
        format!("{size:.2} {}", UNITS[idx])
    }
}

pub fn speed_parts(bytes_per_sec: f64) -> (String, String) {
    const UNITS: [&str; 4] = ["B/s", "KB/s", "MB/s", "GB/s"];
    let mut rate = bytes_per_sec.max(0.0);
    let mut idx = 0;
    while rate >= 1024.0 && idx + 1 < UNITS.len() {
        rate /= 1024.0;
        idx += 1;
    }
    let text = if idx == 0 || rate >= 100.0 {
        format!("{rate:.0}")
    } else if rate >= 10.0 {
        format!("{rate:.1}")
    } else {
        format!("{rate:.2}")
    };
    (text, UNITS[idx].to_owned())
}

pub fn duration(secs: u64) -> String {
    let hours = secs / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else {
        format!("{minutes:02}:{seconds:02}")
    }
}

pub fn format_date(timestamp: u64) -> String {
    Local
        .timestamp_opt(timestamp as i64, 0)
        .single()
        .map_or_else(|| "—".into(), |dt| dt.format("%Y-%m-%d").to_string())
}

pub fn format_updated(timestamp: u64) -> String {
    if timestamp == 0 {
        return "尚未更新".into();
    }
    Local
        .timestamp_opt(timestamp as i64, 0)
        .single()
        .map_or_else(|| "—".into(), |dt| dt.format("%m-%d %H:%M").to_string())
}

pub fn theme_to_index(theme: model::ThemeMode) -> i32 {
    match theme {
        model::ThemeMode::System => 0,
        model::ThemeMode::Light => 1,
        model::ThemeMode::Dark => 2,
    }
}

pub fn index_to_theme(index: i32) -> model::ThemeMode {
    match index {
        1 => model::ThemeMode::Light,
        2 => model::ThemeMode::Dark,
        _ => model::ThemeMode::System,
    }
}

pub fn font_pt_to_index(pt: u32) -> i32 {
    if (model::FONT_SIZE_MIN..=model::FONT_SIZE_MAX).contains(&pt) {
        (pt - model::FONT_SIZE_MIN + 1) as i32
    } else {
        0
    }
}

pub fn index_to_font_pt(index: i32) -> u32 {
    if index <= 0 {
        0
    } else {
        (model::FONT_SIZE_MIN + (index - 1) as u32).min(model::FONT_SIZE_MAX)
    }
}

pub fn log_level_to_index(level: model::LogLevel) -> i32 {
    match level {
        model::LogLevel::Trace => 0,
        model::LogLevel::Debug => 1,
        model::LogLevel::Info => 2,
        model::LogLevel::Warn => 3,
        model::LogLevel::Error => 4,
    }
}

pub fn index_to_log_level(index: i32) -> model::LogLevel {
    match index {
        0 => model::LogLevel::Trace,
        1 => model::LogLevel::Debug,
        2 => model::LogLevel::Info,
        3 => model::LogLevel::Warn,
        4 => model::LogLevel::Error,
        _ => model::LogLevel::Warn,
    }
}

pub fn action_to_index(action: &str) -> i32 {
    match action {
        "proxy" => 1,
        "reject" => 2,
        _ => 0,
    }
}

pub fn index_to_action(index: i32) -> &'static str {
    match index {
        1 => "proxy",
        2 => "reject",
        _ => "direct",
    }
}

pub fn action_label(action: &str) -> &'static str {
    match action {
        "proxy" => "代理",
        "reject" => "拦截",
        _ => "直连",
    }
}

pub fn validate_rules_json(text: &str) -> Result<Value> {
    let value: Value = serde_json::from_str(text).context("规则 JSON 格式无效")?;
    let obj = value.as_object().context("规则根节点必须是 JSON 对象")?;
    ensure!(
        obj.get("version").and_then(Value::as_u64).is_some(),
        "规则缺少整数 version 字段"
    );
    ensure!(
        obj.get("rules").and_then(Value::as_array).is_some(),
        "规则缺少 rules 数组"
    );
    aerobox_for_linux::net::network::rule_set::validate_bytes(text.as_bytes(), false)?;
    Ok(value)
}

pub fn append_quick_rule(current_json: &str, kind_index: i32, raw_value: &str) -> Result<String> {
    let trimmed = raw_value.trim();
    ensure!(!trimmed.is_empty(), "请填写匹配值");
    let mut doc = validate_rules_json(current_json)?;
    let entry = match kind_index {
        0 => {
            let domain = trimmed.trim_start_matches('.');
            ensure!(
                !domain.is_empty()
                    && !domain.contains("://")
                    && !domain.contains('/')
                    && !domain.chars().any(char::is_whitespace),
                "域名格式无效"
            );
            json!({ "domain": [domain] })
        }
        1 => {
            let suffix = trimmed.trim_start_matches('.');
            ensure!(
                !suffix.is_empty()
                    && !suffix.contains("://")
                    && !suffix.contains('/')
                    && !suffix.chars().any(char::is_whitespace),
                "域名后缀格式无效"
            );
            json!({ "domain_suffix": [suffix] })
        }
        2 => {
            ensure!(
                !trimmed.chars().any(char::is_whitespace),
                "域名关键字不能包含空白"
            );
            json!({ "domain_keyword": [trimmed] })
        }
        3 => {
            let _net: ipnetwork::IpNetwork = trimmed
                .parse()
                .context("IP 网段格式无效（示例 192.168.0.0/16）")?;
            json!({ "ip_cidr": [trimmed] })
        }
        4 => {
            let port: u16 = trimmed.parse().context("端口须为 1 到 65535 的整数")?;
            ensure!(port > 0, "端口须在 1 到 65535 之间");
            json!({ "port": [port] })
        }
        _ => bail!("未知规则类型"),
    };
    doc["rules"]
        .as_array_mut()
        .context("规则缺少 rules 数组")?
        .push(entry);
    Ok(model::pretty(&doc))
}

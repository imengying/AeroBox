//! Informational subscription entry classification and quota/expiry extraction.
//!
//! Shared by AeroBox Linux and Android so provider status banners (e.g.
//! `剩余流量：120 GB`, `套餐到期：2027-01-01`, `官网：https://...`) are filtered
//! uniformly out of selectable proxy nodes and parsed for fallback quota/expiry
//! metadata when HTTP headers do not carry `Subscription-Userinfo`.

use serde::Serialize;
use serde_json::Value;

const INFORMATIONAL_SEPARATORS: [char; 4] = [':', '|', ';', ','];

const TRAFFIC_INFO_PREFIXES: &[&str] = &[
    "剩余流量",
    "流量剩余",
    "总流量",
    "已用流量",
    "使用流量",
    "流量信息",
    "remaining traffic",
    "used traffic",
    "total traffic",
    "traffic",
];

const RESET_INFO_PREFIXES: &[&str] = &[
    "距离下次重置剩余",
    "距离下次重置",
    "下次重置剩余",
    "下次重置",
    "重置剩余",
    "重置时间",
    "next reset",
    "traffic reset",
    "reset in",
    "reset time",
    "reset",
];

const EXPIRY_INFO_PREFIXES: &[&str] = &[
    "套餐到期",
    "订阅到期",
    "到期时间",
    "过期时间",
    "有效期",
    "到期",
    "expire date",
    "expires",
    "expiry",
    "valid until",
];

const ANNOUNCEMENT_INFO_PREFIXES: &[&str] = &[
    "官网",
    "官方网址",
    "更新地址",
    "公告",
    "通知",
    "官方群",
    "官方频道",
    "频道",
    "群组",
    "交流群",
    "客服",
    "联系",
    "购买",
    "续费",
    "telegram",
    "tg",
    "channel",
    "group",
    "website",
    "support",
    "contact",
];

/// All informational prefixes sorted descending by character length for greedy
/// matching when no explicit separator is present.
const ALL_INFORMATIONAL_PREFIXES: &[&str] = &[
    "remaining traffic",
    "traffic reset",
    "total traffic",
    "used traffic",
    "expire date",
    "valid until",
    "next reset",
    "reset time",
    "距离下次重置剩余",
    "telegram",
    "reset in",
    "channel",
    "website",
    "support",
    "contact",
    "expires",
    "traffic",
    "距离下次重置",
    "下次重置剩余",
    "expiry",
    "reset",
    "group",
    "剩余流量",
    "流量剩余",
    "已用流量",
    "使用流量",
    "流量信息",
    "下次重置",
    "重置剩余",
    "重置时间",
    "套餐到期",
    "订阅到期",
    "到期时间",
    "过期时间",
    "官方网址",
    "更新地址",
    "官方频道",
    "总流量",
    "有效期",
    "官方群",
    "交流群",
    "官网",
    "公告",
    "通知",
    "频道",
    "群组",
    "客服",
    "联系",
    "购买",
    "续费",
    "到期",
    "tg",
];

const VALUE_LEADING_TRIM: &[char] = &[
    ' ', ':', '|', ';', ',', '-', '_', '/', '(', '[', '【', '；', '，', '。',
];

const PERMANENT_TRIM: &[char] = &[
    ' ', ':', '|', ';', ',', '-', '_', '/', '\\', '(', ')', '[', ']', '【', '】', '。', '.', '!',
    '！',
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilteredNodes {
    pub nodes: Vec<Value>,
    pub informational_names: Vec<String>,
    pub traffic_bytes: Option<u64>,
    pub expire_timestamp_millis: Option<i64>,
}

struct InformationalEntry {
    prefix: String,
    value: String,
}

/// Partition informational banner entries out of parsed proxy nodes and extract
/// fallback traffic quota and expiry timestamps from them.
pub fn filter_informational_nodes(
    nodes: Vec<Value>,
    now_millis: i64,
    tz_offset_secs: i32,
) -> FilteredNodes {
    let mut kept = Vec::with_capacity(nodes.len());
    let mut informational_names = Vec::new();
    let mut traffic_bytes = None;
    let mut expire_timestamp_millis = None;

    for node in nodes {
        let tag = node["tag"].as_str().unwrap_or_default();
        if is_informational_node_name(tag) {
            if traffic_bytes.is_none() {
                traffic_bytes = extract_traffic_bytes(tag);
            }
            if expire_timestamp_millis.is_none() {
                expire_timestamp_millis =
                    extract_expire_timestamp_millis(tag, now_millis, tz_offset_secs);
            }
            informational_names.push(tag.to_owned());
        } else {
            kept.push(node);
        }
    }

    FilteredNodes {
        nodes: kept,
        informational_names,
        traffic_bytes,
        expire_timestamp_millis,
    }
}

pub fn is_informational_node_name(name: &str) -> bool {
    let Some(entry) = parse_informational_entry(name) else {
        return false;
    };
    if matches_any_prefix(&entry.prefix, RESET_INFO_PREFIXES) {
        parse_relative_duration_millis(&entry.value).is_some()
            || parse_civil_date_time(&entry.value).is_some()
            || is_timestamp_value(&entry.value)
    } else if matches_any_prefix(&entry.prefix, EXPIRY_INFO_PREFIXES) {
        parse_civil_date_time(&entry.value).is_some()
            || parse_relative_duration_millis(&entry.value).is_some()
            || is_timestamp_value(&entry.value)
            || is_permanent_validity_value(&entry.value)
    } else if matches_any_prefix(&entry.prefix, TRAFFIC_INFO_PREFIXES) {
        is_traffic_value(&entry.value)
    } else if matches_any_prefix(&entry.prefix, ANNOUNCEMENT_INFO_PREFIXES) {
        is_announcement_value(&entry.value)
    } else {
        false
    }
}

pub fn extract_traffic_bytes(name: &str) -> Option<u64> {
    let entry = parse_informational_entry(name)?;
    if !matches_any_prefix(&entry.prefix, TRAFFIC_INFO_PREFIXES) {
        return None;
    }
    let primary = entry.value.split('/').next().unwrap_or("").trim();
    parse_traffic_amount(primary)
}

pub fn extract_expire_timestamp_millis(
    name: &str,
    now_millis: i64,
    tz_offset_secs: i32,
) -> Option<i64> {
    let entry = parse_informational_entry(name)?;
    if !matches_any_prefix(&entry.prefix, EXPIRY_INFO_PREFIXES) {
        return None;
    }
    if is_permanent_validity_value(&entry.value) {
        return Some(0);
    }
    parse_expire_timestamp(&entry.value, now_millis, tz_offset_secs)
}

fn is_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00A0}' | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}'
    )
}

fn strip_invisible(text: &str) -> String {
    text.chars().filter(|&ch| !is_invisible(ch)).collect()
}

fn parse_informational_entry(name: &str) -> Option<InformationalEntry> {
    let normalized: String = name
        .chars()
        .filter(|&ch| !is_invisible(ch))
        .map(|ch| match ch {
            '：' => ':',
            '｜' => '|',
            '；' => ';',
            '，' => ',',
            other => other,
        })
        .collect();
    let trimmed = normalized
        .trim()
        .trim_start_matches(|ch: char| ch.is_whitespace() || !ch.is_alphanumeric());

    for separator in INFORMATIONAL_SEPARATORS {
        if let Some(index) = trimmed.find(separator) {
            let after = index + separator.len_utf8();
            if index > 0 && after < trimmed.len() {
                let prefix = trimmed[..index].trim();
                let value = trimmed[after..].trim();
                if !prefix.is_empty() && !value.is_empty() {
                    return Some(InformationalEntry {
                        prefix: prefix.to_owned(),
                        value: value.to_owned(),
                    });
                }
            }
        }
    }

    for &prefix in ALL_INFORMATIONAL_PREFIXES {
        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, prefix) {
            let value = rest.trim_start_matches(VALUE_LEADING_TRIM).trim();
            if !value.is_empty() {
                return Some(InformationalEntry {
                    prefix: prefix.to_owned(),
                    value: value.to_owned(),
                });
            }
        }
    }

    None
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() || !text.is_char_boundary(prefix.len()) {
        return None;
    }
    let head = &text[..prefix.len()];
    if head.eq_ignore_ascii_case(prefix) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

fn matches_any_prefix(prefix: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| strip_prefix_ignore_ascii_case(prefix, candidate).is_some())
}

fn is_traffic_value(value: &str) -> bool {
    let mut parts = value.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    if parse_traffic_amount(first.trim()).is_none() {
        return false;
    }
    match parts.next() {
        None => true,
        Some(second) => parts.next().is_none() && parse_traffic_amount(second.trim()).is_some(),
    }
}

fn parse_traffic_amount(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        let frac_start = i + 1;
        let mut j = frac_start;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == frac_start {
            return None;
        }
        i = j;
    }
    let amount: f64 = text[..i].parse().ok()?;
    if !amount.is_finite() || amount < 0.0 {
        return None;
    }
    let unit = text[i..].trim();
    let multiplier: f64 = match unit.to_ascii_uppercase().as_str() {
        "B" | "BYTE" | "BYTES" | "字节" | "字節" => 1.0,
        "KB" | "KIB" => 1024.0,
        "MB" | "MIB" => 1024.0 * 1024.0,
        "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "PB" | "PIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let total = amount * multiplier;
    if !total.is_finite() || total < 0.0 {
        return None;
    }
    Some(total as u64)
}

fn is_permanent_validity_value(value: &str) -> bool {
    let cleaned = strip_invisible(value);
    let trimmed = cleaned.trim().trim_matches(PERMANENT_TRIM);
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "长期有效"
            | "永久有效"
            | "长期"
            | "永久"
            | "永不过期"
            | "不过期"
            | "forever"
            | "permanent"
            | "permanently"
            | "no expiry"
            | "unlimited"
    ) {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("never") {
        let rest_trimmed = rest.trim_start();
        if rest_trimmed.len() < rest.len()
            && matches!(rest_trimmed, "expire" | "expires" | "expired")
        {
            return true;
        }
    }
    false
}

fn is_timestamp_value(value: &str) -> bool {
    (10..=13).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

fn parse_relative_duration_millis(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let amount: i64 = value[..i].parse().ok()?;
    let unit = value[i..].trim();
    let unit_millis: i64 = match unit.to_ascii_lowercase().as_str() {
        "天" | "日" | "day" | "days" | "d" => 24 * 60 * 60 * 1000,
        "小时" | "小時" | "时" | "時" | "hour" | "hours" | "hr" | "hrs" | "h" => {
            60 * 60 * 1000
        }
        "分钟" | "分鐘" | "分" | "minute" | "minutes" | "min" | "mins" | "m" => 60 * 1000,
        "秒" | "秒钟" | "秒鐘" | "second" | "seconds" | "sec" | "secs" | "s" => 1000,
        _ => return None,
    };
    amount.checked_mul(unit_millis)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CivilDateTime {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

fn parse_civil_date_time(value: &str) -> Option<CivilDateTime> {
    let trimmed = value.trim();
    let (date_part, time_part) = match trimmed.find([' ', 'T', 't']) {
        Some(pos) => (&trimmed[..pos], Some(&trimmed[pos + 1..])),
        None => (trimmed, None),
    };
    let (year, month, day) = parse_date_part(date_part)?;
    let (hour, minute, second) = match time_part {
        Some(tp) => parse_time_part(tp)?,
        None => (0, 0, 0),
    };
    Some(CivilDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

fn parse_date_part(text: &str) -> Option<(i32, u32, u32)> {
    let bytes = text.as_bytes();
    if bytes.len() < 8 || !bytes[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let sep1 = bytes[4];
    if !matches!(sep1, b'-' | b'/' | b'.') {
        return None;
    }
    let rest = &text[5..];
    let sep2_idx = rest.find(['-', '/', '.'])?;
    let month_str = &rest[..sep2_idx];
    let day_str = &rest[sep2_idx + 1..];
    if !(1..=2).contains(&month_str.len())
        || !(1..=2).contains(&day_str.len())
        || !month_str.bytes().all(|b| b.is_ascii_digit())
        || !day_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year: i32 = text[..4].parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day: u32 = day_str.parse().ok()?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

fn parse_time_part(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split(':');
    let hour_str = parts.next()?;
    let min_str = parts.next()?;
    let sec_str = parts.next();
    if parts.next().is_some() {
        return None;
    }
    if !(1..=2).contains(&hour_str.len())
        || min_str.len() != 2
        || !hour_str.bytes().all(|b| b.is_ascii_digit())
        || !min_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hour: u32 = hour_str.parse().ok()?;
    let minute: u32 = min_str.parse().ok()?;
    let second: u32 = match sec_str {
        Some(s) => {
            if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse().ok()?
        }
        None => 0,
    };
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_expire_timestamp(value: &str, now_millis: i64, tz_offset_secs: i32) -> Option<i64> {
    if is_timestamp_value(value) {
        let ts: i64 = value.parse().ok()?;
        return if value.len() == 10 {
            ts.checked_mul(1000)
        } else {
            Some(ts)
        };
    }
    if let Some(duration) = parse_relative_duration_millis(value) {
        return now_millis.checked_add(duration);
    }
    let dt = parse_civil_date_time(value)?;
    let days = days_from_civil(dt.year, dt.month, dt.day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(dt.hour) * 3600)?
        .checked_add(i64::from(dt.minute) * 60)?
        .checked_add(i64::from(dt.second))?
        .checked_sub(i64::from(tz_offset_secs))?;
    secs.checked_mul(1000)
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_announcement_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("t.me/")
        || lower.contains("telegram")
        || lower.contains("wechat")
    {
        return true;
    }
    let chars: Vec<char> = lower.chars().collect();
    for i in 0..chars.len() {
        // tg[:/\s]
        if i + 2 < chars.len()
            && chars[i] == 't'
            && chars[i + 1] == 'g'
            && (chars[i + 2] == ':' || chars[i + 2] == '/' || chars[i + 2].is_whitespace())
        {
            return true;
        }
        // @\w{3,}
        if chars[i] == '@'
            && i + 3 < chars.len()
            && chars[i + 1..=i + 3].iter().copied().all(is_word_char)
        {
            return true;
        }
        // qq[:：]?\d{5,}
        if i + 2 < chars.len() && chars[i] == 'q' && chars[i + 1] == 'q' {
            let mut j = i + 2;
            if j < chars.len() && matches!(chars[j], ':' | '：') {
                j += 1;
            }
            if j + 5 <= chars.len() && chars[j..j + 5].iter().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
        // wx[:：]?\w+
        if i + 2 < chars.len() && chars[i] == 'w' && chars[i + 1] == 'x' {
            let mut j = i + 2;
            if j < chars.len() && matches!(chars[j], ':' | '：') {
                j += 1;
            }
            if j < chars.len() && is_word_char(chars[j]) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_traffic_reset_expiry_and_announcement_banners() {
        for banner in [
            "剩余流量：120.5 GB",
            "Remaining Traffic: 100 GiB / 200 GiB",
            "距离下次重置剩余：15 天",
            "Next Reset: 2027-01-15",
            "套餐到期：2027-12-31",
            "Expires: 2027/06/01 12:30:45",
            "有效期：长期有效",
            "Expire Date: Never Expires!",
            "官网：https://example.com",
            "官方频道：t.me/aerobox",
            "Telegram: @aerobox_news",
            "客服：QQ:123456",
            "联系：wx：abc_123",
            "🔥 剩余流量 50GB",
        ] {
            assert!(is_informational_node_name(banner), "missed banner {banner}");
        }

        for real in [
            "Hong Kong 01",
            "香港-高速节点",
            "US | Premium 10Gbps",
            "官网高速专线",
            "剩余节点-东京",
            "Tokyo Reset Node",
        ] {
            assert!(
                !is_informational_node_name(real),
                "false positive on real node {real}"
            );
        }
    }

    #[test]
    fn extracts_traffic_and_expiry_timestamps() {
        assert_eq!(
            extract_traffic_bytes("剩余流量：100 GB / 200 GB"),
            Some(100 * 1024 * 1024 * 1024)
        );
        assert_eq!(
            extract_traffic_bytes("Remaining Traffic: 1.5 MiB"),
            Some((1.5 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(
            extract_expire_timestamp_millis("套餐到期：长期有效", 0, 0),
            Some(0)
        );
        assert_eq!(
            extract_expire_timestamp_millis("套餐到期：1800000000", 0, 0),
            Some(1_800_000_000_000)
        );
        assert_eq!(
            extract_expire_timestamp_millis("套餐到期：10 天", 1_000_000, 0),
            Some(1_000_000 + 10 * 86_400_000)
        );
        // 2027-01-01 00:00:00 UTC = 1798761600s
        assert_eq!(
            extract_expire_timestamp_millis("套餐到期：2027-01-01", 0, 0),
            Some(1_798_761_600_000)
        );
        // With UTC+8 (28800s), local 2027-01-01 08:00:00 == UTC 2027-01-01 00:00:00.
        assert_eq!(
            extract_expire_timestamp_millis("套餐到期：2027-01-01 08:00:00", 0, 8 * 3600),
            Some(1_798_761_600_000)
        );
        // Reject invalid calendar dates like Feb 29 on non-leap year.
        assert_eq!(
            extract_expire_timestamp_millis("套餐到期：2027-02-29", 0, 0),
            None
        );
        assert!(extract_expire_timestamp_millis("套餐到期：2028-02-29", 0, 0).is_some());
    }

    #[test]
    fn filters_informational_nodes_and_preserves_order() {
        let input = vec![
            json!({"type": "socks", "tag": "剩余流量：120 GB", "server": "1.1.1.1", "server_port": 443}),
            json!({"type": "socks", "tag": "套餐到期：2027-01-01", "server": "1.1.1.1", "server_port": 443}),
            json!({"type": "socks", "tag": "HK-01", "server": "hk.example", "server_port": 443}),
            json!({"type": "socks", "tag": "官网：https://example.com", "server": "1.1.1.1", "server_port": 443}),
            json!({"type": "socks", "tag": "JP-01", "server": "jp.example", "server_port": 443}),
        ];
        let filtered = filter_informational_nodes(input, 0, 0);
        assert_eq!(filtered.nodes.len(), 2);
        assert_eq!(filtered.nodes[0]["tag"], "HK-01");
        assert_eq!(filtered.nodes[1]["tag"], "JP-01");
        assert_eq!(filtered.informational_names.len(), 3);
        assert_eq!(filtered.traffic_bytes, Some(120 * 1024 * 1024 * 1024));
        assert_eq!(filtered.expire_timestamp_millis, Some(1_798_761_600_000));
    }
}

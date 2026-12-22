//! Shared subscription metadata, header/comment extraction, and import-link
//! unwrapping for Linux and Android.
use crate::{decode, unescape};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::HashMap;
use url::Url;

const SUPPORTED_COMMENT_KEYS: [&str; 3] = [
    "profile-title",
    "profile-update-interval",
    "subscription-userinfo",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SubscriptionUserInfo {
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_timestamp_ms: Option<u64>,
    pub expire_timestamp_secs: Option<u64>,
}

impl SubscriptionUserInfo {
    pub fn remaining_bytes(&self) -> Option<u64> {
        let total = self.total_bytes?;
        Some(
            total
                .saturating_sub(self.upload_bytes.unwrap_or(0))
                .saturating_sub(self.download_bytes.unwrap_or(0)),
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportMetadata {
    pub sanitized_content: String,
    /// Explicit title from headers (`Profile-Title`, `Content-Disposition`) or leading comments.
    pub explicit_title: Option<String>,
    /// Resolved title: `explicit_title` falling back to `derive_subscription_name(source_url)`.
    pub profile_title: Option<String>,
    pub canonical_url: Option<String>,
    pub update_interval_hours: Option<u64>,
    pub update_interval_ms: Option<u64>,
    pub user_info: Option<SubscriptionUserInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedImportLink {
    pub url: String,
    pub name: Option<String>,
}

/// Unwrap app-specific remote subscription wrappers (`hiddify://import/...`,
/// `sing-box://import-remote-profile?...`, `clash://install-config?...`).
/// Returns `Ok(None)` when `input` is not one of those wrapper schemes.
pub fn unwrap_import_link(input: &str) -> Result<Option<UnwrappedImportLink>> {
    let input = input.trim_start_matches('\u{feff}').trim();
    if let Some(wrapped) = input.strip_prefix("hiddify://import/") {
        let source = if wrapped.starts_with("http://") || wrapped.starts_with("https://") {
            wrapped.to_owned()
        } else {
            unescape(wrapped)
        };
        ensure!(
            source.starts_with("http://") || source.starts_with("https://"),
            "导入链接须指向 HTTP 或 HTTPS 订阅"
        );
        return Ok(Some(UnwrappedImportLink {
            url: source,
            name: None,
        }));
    }
    if input.starts_with("sing-box://import-remote-profile")
        || input.starts_with("clash://install-config")
    {
        let wrapped = Url::parse(input).context("导入链接无效")?;
        let source = wrapped
            .query_pairs()
            .find(|(k, _)| k == "url")
            .map(|(_, v)| v.into_owned())
            .context("导入链接缺少订阅地址")?;
        ensure!(
            source.starts_with("http://") || source.starts_with("https://"),
            "导入链接须指向 HTTP 或 HTTPS 订阅"
        );
        let name = wrapped
            .query_pairs()
            .find(|(k, _)| k == "name")
            .map(|(_, v)| v.into_owned())
            .or_else(|| wrapped.fragment().map(unescape));
        return Ok(Some(UnwrappedImportLink { url: source, name }));
    }
    Ok(None)
}

pub fn parse_metadata(
    source: &str,
    source_url: Option<&str>,
    headers: &[(String, String)],
) -> ImportMetadata {
    let (sanitized_content, comments) = parse_leading_comment_metadata(source);
    let header = |name: &str| -> Option<&str> {
        headers.iter().find_map(|(k, v)| {
            k.eq_ignore_ascii_case(name)
                .then(|| v.trim())
                .filter(|v| !v.is_empty())
        })
    };

    let header_title = header("Profile-Title").map(decode_metadata_value);
    let comment_title = comments
        .get("profile-title")
        .map(|v| decode_metadata_value(v));
    let content_disposition_title =
        header("Content-Disposition").and_then(extract_filename_from_content_disposition);

    let explicit_title = first_non_blank([
        header_title.as_deref(),
        comment_title.as_deref(),
        content_disposition_title.as_deref(),
    ]);
    let derived_title = source_url.and_then(derive_subscription_name);
    let profile_title = first_non_blank([explicit_title.as_deref(), derived_title.as_deref()]);

    let update_interval_hours = header("Profile-Update-Interval")
        .and_then(parse_update_interval_hours)
        .or_else(|| {
            comments
                .get("profile-update-interval")
                .and_then(|v| parse_update_interval_hours(v))
        });
    let update_interval_ms = update_interval_hours.and_then(|h| h.checked_mul(3_600_000));

    let canonical_url = match header("Moved-Permanently-To") {
        Some(moved) => is_same_origin_https_redirect(source_url, moved).then(|| moved.to_owned()),
        None => source_url
            .filter(|url| is_valid_remote_https_url(url))
            .map(str::to_owned),
    };

    let user_info = header("Subscription-Userinfo")
        .or_else(|| comments.get("subscription-userinfo").map(String::as_str))
        .and_then(parse_subscription_userinfo);

    ImportMetadata {
        sanitized_content,
        explicit_title,
        profile_title,
        canonical_url,
        update_interval_hours,
        update_interval_ms,
        user_info,
    }
}

pub fn is_valid_remote_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme().eq_ignore_ascii_case("https") && parsed.host_str().is_some()
}

pub fn derive_subscription_name(url: &str) -> Option<String> {
    let parsed = Url::parse(url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if let Some(fragment) = parsed.fragment() {
        let decoded = unescape(fragment);
        let trimmed = decoded.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(mut segments) = parsed.path_segments()
        && let Some(last) = segments.rfind(|s| !s.is_empty())
    {
        let decoded = unescape(last);
        if let Some(name) = sanitize_profile_file_name(&decoded) {
            return Some(name);
        }
    }
    parsed.host_str().and_then(sanitize_profile_file_name)
}

fn is_same_origin_https_redirect(source_url: Option<&str>, target_url: &str) -> bool {
    let Some(source_url) = source_url else {
        return false;
    };
    let (Ok(source), Ok(target)) = (Url::parse(source_url.trim()), Url::parse(target_url.trim()))
    else {
        return false;
    };
    source.scheme().eq_ignore_ascii_case("https")
        && target.scheme().eq_ignore_ascii_case("https")
        && source
            .host_str()
            .zip(target.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && source.port_or_known_default() == target.port_or_known_default()
}

fn parse_leading_comment_metadata(source: &str) -> (String, HashMap<String, String>) {
    let mut lines: Vec<&str> = source.split('\n').collect();
    let mut values = HashMap::new();
    let limit = lines.len().min(10);
    for line in lines.iter_mut().take(limit) {
        let raw = line.strip_suffix('\r').unwrap_or(line);
        if let Some((key, value)) = parse_comment_metadata_line(raw)
            && SUPPORTED_COMMENT_KEYS.contains(&key.as_str())
        {
            values.insert(key, value);
            *line = "";
        }
    }
    (lines.join("\n"), values)
}

fn parse_comment_metadata_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim_start();
    let after_prefix = trimmed
        .strip_prefix("//")
        .or_else(|| trimmed.strip_prefix('#'))
        .or_else(|| trimmed.strip_prefix(';'))?;
    let after_prefix = after_prefix.trim_start();
    let (key, value) = after_prefix.split_once(':')?;
    let key = key.trim();
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
        return None;
    }
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some((key.to_ascii_lowercase(), value.to_owned()))
}

fn decode_metadata_value(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("base64:") {
        let encoded = &trimmed[7..];
        if !encoded.is_empty()
            && let Ok(decoded) = decode(encoded)
        {
            return decoded;
        }
    }
    trimmed.to_owned()
}

fn extract_filename_from_content_disposition(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    if let Some(pos) = lower.find("filename*") {
        let rest = &value[pos + "filename*".len()..];
        if let Some(after_eq) = rest.trim_start().strip_prefix('=') {
            let param = after_eq.split(';').next().unwrap_or("").trim();
            let param_lower = param.to_ascii_lowercase();
            if let Some(idx) = param_lower.find("utf-8''") {
                let encoded = &param[idx + "utf-8''".len()..];
                let decoded = unescape(encoded);
                return sanitize_profile_file_name(&decoded);
            }
        }
    }
    for part in value.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=')
            && k.trim().eq_ignore_ascii_case("filename")
        {
            return sanitize_profile_file_name(v);
        }
    }
    None
}

fn sanitize_profile_file_name(value: &str) -> Option<String> {
    let trimmed = value.trim().trim_matches(['"', '\'']).trim();
    if trimmed.is_empty() {
        return None;
    }
    let stem = match trimmed.rfind('.') {
        Some(dot) if dot > 0 => &trimmed[..dot],
        _ => trimmed,
    };
    Some(if stem.is_empty() { trimmed } else { stem }.to_owned())
}

fn parse_update_interval_hours(value: &str) -> Option<u64> {
    let hours: u64 = value.trim().parse().ok()?;
    if hours == 0 {
        return None;
    }
    let ms = hours.checked_mul(3_600_000)?;
    if ms > i64::MAX as u64 {
        return None;
    }
    Some(hours)
}

fn parse_subscription_userinfo(value: &str) -> Option<SubscriptionUserInfo> {
    let mut pairs = HashMap::new();
    for entry in value.split(';') {
        let Some((key, raw)) = entry.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let raw = raw.trim();
        if !key.is_empty() && !raw.is_empty() {
            pairs.insert(key, raw);
        }
    }
    if pairs.is_empty() {
        return None;
    }
    let parse_u64 = |key: &str| pairs.get(key).and_then(|v| v.parse::<u64>().ok());
    let expire_raw = parse_u64("expire");
    let (expire_timestamp_ms, expire_timestamp_secs) = match expire_raw {
        Some(ts) if ts >= 1_000_000_000_000 => (Some(ts), Some(ts / 1000)),
        Some(ts) => (ts.checked_mul(1000), Some(ts)),
        None => (None, None),
    };
    Some(SubscriptionUserInfo {
        upload_bytes: parse_u64("upload"),
        download_bytes: parse_u64("download"),
        total_bytes: parse_u64("total").or_else(|| parse_u64("totl")),
        expire_timestamp_ms,
        expire_timestamp_secs,
    })
}

fn first_non_blank<'a>(values: impl IntoIterator<Item = Option<&'a str>>) -> Option<String> {
    values
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_owned)
}

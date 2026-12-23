use crate::{Result, error};
use serde_json::Value;

/// Parse a non-negative Go-style duration string into exact nanoseconds.
pub fn parse_duration_nanos(raw: &str) -> Result<u64> {
    parse_nanos_str(raw, "duration")
}

/// Exact nonnegative Go-style components, bounded by Go's signed nanoseconds.
pub(crate) fn nanos(value: &Value, path: &str) -> Result<u64> {
    let text = value.as_str().ok_or_else(|| {
        error(
            path,
            "expected a non-negative duration with ns/us/ms/s/m/h units",
        )
    })?;
    parse_nanos_str(text, path)
}

fn parse_nanos_str(text: &str, path: &str) -> Result<u64> {
    let invalid = || {
        error(
            path,
            "expected a non-negative duration with ns/us/ms/s/m/h units",
        )
    };
    let mut remaining = text.strip_prefix('+').unwrap_or(text);
    if remaining == "0" {
        return Ok(0);
    }
    if remaining.is_empty() || remaining.len() > 256 {
        return Err(invalid());
    }
    let mut total = 0u128;
    while !remaining.is_empty() {
        let end = remaining
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(invalid)?;
        let (number, rest) = remaining.split_at(end);
        let (unit, multiplier) = [
            ("ns", 1u128),
            ("us", 1_000),
            ("µs", 1_000),
            ("μs", 1_000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(unit))
        .ok_or_else(invalid)?;
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if (whole.is_empty() && fraction.is_empty())
            || fraction.len() > 18
            || !fraction.bytes().all(|v| v.is_ascii_digit())
            || (number.contains('.') && fraction.is_empty())
        {
            return Err(invalid());
        }
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<u128>().map_err(|_| invalid())?
        };
        let fractional_nanos = if fraction.is_empty() {
            0
        } else {
            let divisor = 10u128.pow(fraction.len() as u32);
            let product = fraction
                .parse::<u128>()
                .map_err(|_| invalid())?
                .checked_mul(multiplier)
                .ok_or_else(invalid)?;
            if !product.is_multiple_of(divisor) {
                return Err(error(path, "duration requires whole nanoseconds"));
            }
            product / divisor
        };
        total = whole
            .checked_mul(multiplier)
            .and_then(|v| v.checked_add(fractional_nanos))
            .and_then(|v| total.checked_add(v))
            .filter(|v| *v <= i64::MAX as u128)
            .ok_or_else(|| error(path, "duration exceeds Go's signed nanosecond range"))?;
        remaining = &rest[unit.len()..];
    }
    Ok(total as u64)
}

pub(crate) fn millis(value: &Value, path: &str) -> Result<u32> {
    let nanos = nanos(value, path)?;
    if !nanos.is_multiple_of(1_000_000) {
        return Err(error(path, "this option requires whole milliseconds"));
    }
    u32::try_from(nanos / 1_000_000)
        .map_err(|_| error(path, "duration exceeds 4294967295 milliseconds"))
}

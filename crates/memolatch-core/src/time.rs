//! Zero-dependency UTC RFC-3339 timestamp formatting/parsing (Howard Hinnant
//! civil-calendar algorithm) and monotonic ULID ID generation (`mem_<ulid>`,
//! `ev_<ulid>`).

use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ulid::{Generator, Ulid};

use crate::error::{MemolatchError, Result};

const MS_PER_SEC: i64 = 1_000;
const SECS_PER_DAY: i64 = 86_400;
const DAYS_PER_ERA: i64 = 146_097;
const EPOCH_SHIFT_DAYS: i64 = 719_468;

static ULID_GENERATOR: LazyLock<Mutex<Generator>> = LazyLock::new(|| Mutex::new(Generator::new()));

/// Returns the current UTC wall-clock timestamp in milliseconds since Unix epoch.
///
/// Handles clocks set before `1970-01-01T00:00:00Z` without panicking.
pub fn now_utc_ms() -> i64 {
    let now = SystemTime::now();
    match now.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(err) => {
            let before = err.duration();
            let ms = i64::try_from(before.as_millis()).unwrap_or(i64::MAX);
            ms.saturating_neg()
        }
    }
}

/// Returns the current UTC wall-clock timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_rfc3339_utc() -> String {
    format_rfc3339_utc(now_utc_ms())
}

/// Formats a UTC Unix epoch timestamp in milliseconds as canonical RFC-3339 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's proleptic Gregorian
/// civil-calendar algorithm.
pub fn format_rfc3339_utc(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(MS_PER_SEC);
    let days = total_secs.div_euclid(SECS_PER_DAY);
    let secs_of_day = total_secs.rem_euclid(SECS_PER_DAY);

    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns the UTC `YYYY-MM` partition key (e.g., `"2026-12"`) for an epoch
/// millisecond timestamp, used for `inbox/YYYY-MM/` storage partitioning.
pub fn year_month_utc(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(MS_PER_SEC);
    let days = total_secs.div_euclid(SECS_PER_DAY);
    let (year, month, _day) = civil_from_days(days);
    format!("{year:04}-{month:02}")
}

/// Parses an RFC-3339 UTC (or numeric-offset) timestamp string into Unix epoch
/// milliseconds.
///
/// Accepts `YYYY-MM-DDTHH:MM:SSZ`, lowercase `t`/`z` or space date-time
/// separator, optional fractional seconds (`.fff...`, truncated to millisecond
/// precision), and numeric offsets (`+HH:MM` / `-HH:MM`). Strictly validates
/// calendar month lengths and Gregorian leap years.
pub fn parse_rfc3339_utc(s: &str) -> Result<i64> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 20 {
        return Err(MemolatchError::InvalidInput(format!(
            "invalid RFC-3339 timestamp '{trimmed}': too short"
        )));
    }

    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(MemolatchError::InvalidInput(format!(
            "invalid RFC-3339 timestamp '{trimmed}': malformed separators"
        )));
    }

    let year = i64::from(parse_fixed_u32(trimmed, 0, 4)?);
    let month = parse_fixed_u32(trimmed, 5, 2)?;
    let day = parse_fixed_u32(trimmed, 8, 2)?;
    let hour = parse_fixed_u32(trimmed, 11, 2)?;
    let minute = parse_fixed_u32(trimmed, 14, 2)?;
    let second = parse_fixed_u32(trimmed, 17, 2)?;

    if !(1..=12).contains(&month) {
        return Err(MemolatchError::InvalidInput(format!(
            "invalid RFC-3339 timestamp '{trimmed}': month {month} out of range"
        )));
    }

    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(MemolatchError::InvalidInput(format!(
            "invalid RFC-3339 timestamp '{trimmed}': day {day} out of range for {year:04}-{month:02}"
        )));
    }

    if hour > 23 || minute > 59 || second > 59 {
        return Err(MemolatchError::InvalidInput(format!(
            "invalid RFC-3339 timestamp '{trimmed}': time {hour:02}:{minute:02}:{second:02} out of range"
        )));
    }

    let mut pos = 19;
    let mut millis: i64 = 0;

    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        let mut scale: i64 = 100;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            if scale > 0 {
                millis += i64::from(bytes[pos] - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return Err(MemolatchError::InvalidInput(format!(
                "invalid RFC-3339 timestamp '{trimmed}': missing fractional digits after '.'"
            )));
        }
    }

    if pos >= bytes.len() {
        return Err(MemolatchError::InvalidInput(format!(
            "invalid RFC-3339 timestamp '{trimmed}': missing timezone designator"
        )));
    }

    let tz_offset_secs: i64 = match bytes[pos] {
        b'Z' | b'z' => {
            if pos + 1 != bytes.len() {
                return Err(MemolatchError::InvalidInput(format!(
                    "invalid RFC-3339 timestamp '{trimmed}': trailing characters after 'Z'"
                )));
            }
            0
        }
        b'+' | b'-' => {
            let sign: i64 = if bytes[pos] == b'+' { 1 } else { -1 };
            if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                return Err(MemolatchError::InvalidInput(format!(
                    "invalid RFC-3339 timestamp '{trimmed}': invalid timezone offset"
                )));
            }
            let off_hour = parse_fixed_u32(trimmed, pos + 1, 2)?;
            let off_min = parse_fixed_u32(trimmed, pos + 4, 2)?;
            if off_hour > 23 || off_min > 59 {
                return Err(MemolatchError::InvalidInput(format!(
                    "invalid RFC-3339 timestamp '{trimmed}': timezone offset out of range"
                )));
            }
            sign * (i64::from(off_hour) * 3_600 + i64::from(off_min) * 60)
        }
        _ => {
            return Err(MemolatchError::InvalidInput(format!(
                "invalid RFC-3339 timestamp '{trimmed}': unexpected timezone designator"
            )));
        }
    };

    let days = days_from_civil(year, month, day);
    let secs_of_day = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);

    let total_secs = days
        .checked_mul(SECS_PER_DAY)
        .and_then(|d| d.checked_add(secs_of_day))
        .and_then(|s_val| s_val.checked_sub(tz_offset_secs))
        .ok_or_else(|| {
            MemolatchError::InvalidInput(format!(
                "RFC-3339 timestamp '{trimmed}' overflows supported range"
            ))
        })?;

    total_secs
        .checked_mul(MS_PER_SEC)
        .and_then(|ms| ms.checked_add(millis))
        .ok_or_else(|| {
            MemolatchError::InvalidInput(format!(
                "RFC-3339 timestamp '{trimmed}' overflows millisecond range"
            ))
        })
}

/// Normalizes any valid RFC-3339 timestamp (including explicit `±HH:MM` offsets
/// and fractional seconds) into canonical UTC `YYYY-MM-DDTHH:MM:SSZ` so
/// lexicographical SQLite comparisons and read-time checks are 100% consistent.
pub fn normalize_rfc3339_utc(s: &str) -> Result<String> {
    let epoch_ms = parse_rfc3339_utc(s)?;
    Ok(format_rfc3339_utc(epoch_ms))
}

/// Adds `ttl_seconds` to an RFC-3339 UTC timestamp and returns the resulting
/// canonical RFC-3339 UTC string.
pub fn add_seconds_rfc3339(rfc3339: &str, ttl_seconds: u64) -> Result<String> {
    let base_ms = parse_rfc3339_utc(rfc3339)?;
    let delta_ms = i64::try_from(ttl_seconds)
        .ok()
        .and_then(|secs| secs.checked_mul(MS_PER_SEC))
        .ok_or_else(|| {
            MemolatchError::InvalidInput(format!("TTL seconds {ttl_seconds} overflows range"))
        })?;
    let target_ms = base_ms.checked_add(delta_ms).ok_or_else(|| {
        MemolatchError::InvalidInput(format!(
            "adding {ttl_seconds}s to '{rfc3339}' overflows timestamp range"
        ))
    })?;
    Ok(format_rfc3339_utc(target_ms))
}

/// Generates a new strictly monotonic ULID using the process-wide generator.
pub fn next_monotonic_ulid() -> Ulid {
    let mut guard = ULID_GENERATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match guard.generate() {
        Ok(id) => id,
        Err(overflow) => overflow.commit_overflow_increment(),
    }
}

/// Generates a time-sortable unique memory entry ID (`"mem_<ulid>"`).
pub fn new_entry_id() -> String {
    format!("mem_{}", next_monotonic_ulid())
}

/// Generates a time-sortable unique immutable evidence reference ID (`"ev_<ulid>"`).
pub fn new_ref_id() -> String {
    format!("ev_{}", next_monotonic_ulid())
}

/// Howard Hinnant's `civil_from_days`: converts days since `1970-01-01` to
/// proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + EPOCH_SHIFT_DAYS;
    let era = z.div_euclid(DAYS_PER_ERA);
    let doe = z.rem_euclid(DAYS_PER_ERA); // [0, 146_096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    let month_u32 = u32::try_from(m).unwrap_or(1);
    let day_u32 = u32::try_from(d).unwrap_or(1);
    (year, month_u32, day_u32)
}

/// Howard Hinnant's `days_from_civil`: converts proleptic Gregorian
/// `(year, month, day)` to days since `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400); // [0, 399]
    let m = i64::from(month);
    let mp = if month > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146_096]
    era * DAYS_PER_ERA + doe - EPOCH_SHIFT_DAYS
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_fixed_u32(input: &str, start: usize, len: usize) -> Result<u32> {
    let slice = input.get(start..start + len).ok_or_else(|| {
        MemolatchError::InvalidInput(format!("invalid RFC-3339 timestamp '{input}'"))
    })?;
    let mut acc: u32 = 0;
    for byte in slice.bytes() {
        if !byte.is_ascii_digit() {
            return Err(MemolatchError::InvalidInput(format!(
                "invalid RFC-3339 timestamp '{input}': expected ASCII digits in '{slice}'"
            )));
        }
        acc = acc * 10 + u32::from(byte - b'0');
    }
    Ok(acc)
}

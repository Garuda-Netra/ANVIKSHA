//! Common UTC timestamps and explicit source-timezone primitives.
//!
//! Source timestamps are modeled explicitly so missing or unknown original
//! timestamps are never silently replaced with current time or fabricated defaults.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{CoreError, CoreResult};

/// Validated UTC timestamp represented as seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Timestamp {
    unix_secs: i64,
    nanos: u32,
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawTs {
            unix_secs: i64,
            nanos: u32,
        }
        let raw = RawTs::deserialize(deserializer)?;
        Self::from_unix(raw.unix_secs, raw.nanos).map_err(serde::de::Error::custom)
    }
}

impl Timestamp {
    /// Creates a `Timestamp` from Unix epoch seconds and sub-second nanoseconds.
    pub fn from_unix(unix_secs: i64, nanos: u32) -> CoreResult<Self> {
        if nanos >= 1_000_000_000 {
            return Err(CoreError::InvalidDomainData {
                field: "timestamp.nanos",
                reason: "nanoseconds must be strictly less than 1_000_000_000",
            });
        }
        Ok(Self { unix_secs, nanos })
    }

    /// Captures the current system wall-clock time in UTC.
    pub fn now_utc() -> CoreResult<Self> {
        let duration = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
            CoreError::UnsupportedOperation {
                operation: "Timestamp::now_utc",
                reason: "system clock is earlier than the Unix epoch",
            }
        })?;
        let unix_secs =
            i64::try_from(duration.as_secs()).map_err(|_| CoreError::InvalidDomainData {
                field: "timestamp.unix_secs",
                reason: "system clock seconds overflow i64",
            })?;
        Ok(Self {
            unix_secs,
            nanos: duration.subsec_nanos(),
        })
    }

    /// Parses an RFC 3339 UTC timestamp string (`YYYY-MM-DDTHH:MM:SSZ` or fractional seconds).
    pub fn parse_utc_rfc3339(input: &str) -> CoreResult<Self> {
        let s = input.trim();
        let without_z = s.strip_suffix('Z').ok_or(CoreError::InvalidDomainData {
            field: "timestamp",
            reason: "UTC RFC 3339 timestamp must end with 'Z'",
        })?;

        let (date_part, time_part) =
            without_z
                .split_once('T')
                .ok_or(CoreError::InvalidDomainData {
                    field: "timestamp",
                    reason: "timestamp must use 'T' separator between date and time",
                })?;

        let (year, month, day) = parse_date_ymd(date_part)?;
        let (hms_part, frac_nanos) = match time_part.split_once('.') {
            Some((hms, frac)) => (hms, parse_fractional_nanos(frac)?),
            None => (time_part, 0),
        };
        let (hour, minute, second) = parse_time_hms(hms_part)?;

        let days = days_from_civil(year, month, day);
        let secs = days
            .checked_mul(86_400)
            .and_then(|d| d.checked_add(i64::from(hour) * 3_600))
            .and_then(|d| d.checked_add(i64::from(minute) * 60))
            .and_then(|d| d.checked_add(i64::from(second)))
            .ok_or(CoreError::InvalidDomainData {
                field: "timestamp",
                reason: "timestamp out of supported i64 range",
            })?;

        Self::from_unix(secs, frac_nanos)
    }

    /// Returns whole seconds since 1970-01-01T00:00:00Z.
    pub fn unix_secs(&self) -> i64 {
        self.unix_secs
    }

    /// Returns sub-second nanoseconds (`0..1_000_000_000`).
    pub fn nanos(&self) -> u32 {
        self.nanos
    }

    /// Formats the timestamp as canonical UTC RFC 3339.
    pub fn to_rfc3339(&self) -> String {
        let days = self.unix_secs.div_euclid(86_400);
        let secs_of_day = self.unix_secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = secs_of_day / 3_600;
        let minute = (secs_of_day % 3_600) / 60;
        let second = secs_of_day % 60;

        if self.nanos == 0 {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        } else {
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:09}Z",
                self.nanos
            )
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

/// Timezone context preserved alongside an observed source timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimezoneInfo {
    /// Explicitly reported as UTC.
    Utc,
    /// Fixed offset from UTC in minutes (for example `+05:30` -> `330`).
    FixedOffsetMinutes(i16),
    /// Named IANA timezone string reported by the source (for example `Asia/Kolkata`).
    Named(String),
    /// Source did not expose timezone information.
    Unknown,
}

impl TimezoneInfo {
    /// Validates and wraps a named IANA-style timezone label.
    pub fn named(raw: impl AsRef<str>) -> CoreResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "TimezoneInfo",
                field: "name",
            });
        }
        if trimmed.len() > 64 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(CoreError::InvalidDomainData {
                field: "timezone",
                reason: "timezone name must be 1..=64 printable ASCII characters",
            });
        }
        Ok(Self::Named(trimmed.to_owned()))
    }

    /// Validates a fixed UTC offset within `-14:00` to `+14:00` (`-840..=840` minutes).
    pub fn fixed_offset_minutes(minutes: i16) -> CoreResult<Self> {
        if !(-840..=840).contains(&minutes) {
            return Err(CoreError::InvalidDomainData {
                field: "timezone.offset_minutes",
                reason: "UTC offset minutes must be within -840..=840",
            });
        }
        Ok(Self::FixedOffsetMinutes(minutes))
    }
}

/// Reason a source timestamp could not be determined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimestampUnavailableReason {
    /// Platform or record does not expose a timestamp publicly.
    NotExposedBySource,
    /// Access to timestamp details is gated or restricted.
    RestrictedBySource,
    /// Source returned an unparseable timestamp string (preserved as raw text elsewhere).
    UnparseableOriginalFormat,
}

/// Explicit representation of an original source timestamp when available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceTimestamp {
    /// Original timestamp observed from the source.
    Available {
        timestamp: Timestamp,
        timezone: TimezoneInfo,
        raw_original: Option<String>,
    },
    /// Original timestamp was not exposed or could not be obtained.
    Unavailable { reason: TimestampUnavailableReason },
}

impl SourceTimestamp {
    /// Constructs an available source timestamp, trimming optional raw original text.
    pub fn available(
        timestamp: Timestamp,
        timezone: TimezoneInfo,
        raw_original: Option<&str>,
    ) -> CoreResult<Self> {
        let cleaned_raw = match raw_original {
            Some(text) => {
                let t = text.trim();
                if t.is_empty() {
                    return Err(CoreError::InvalidDomainData {
                        field: "source_timestamp.raw_original",
                        reason: "raw_original cannot be blank when provided",
                    });
                }
                Some(t.to_owned())
            }
            None => None,
        };
        Ok(Self::Available {
            timestamp,
            timezone,
            raw_original: cleaned_raw,
        })
    }

    /// Constructs an explicitly unavailable source timestamp.
    pub fn unavailable(reason: TimestampUnavailableReason) -> Self {
        Self::Unavailable { reason }
    }
}

fn parse_date_ymd(date_part: &str) -> CoreResult<(i64, u32, u32)> {
    let mut parts = date_part.split('-');
    let year_s = parts.next().ok_or(CoreError::InvalidDomainData {
        field: "timestamp.date",
        reason: "missing year",
    })?;
    let month_s = parts.next().ok_or(CoreError::InvalidDomainData {
        field: "timestamp.date",
        reason: "missing month",
    })?;
    let day_s = parts.next().ok_or(CoreError::InvalidDomainData {
        field: "timestamp.date",
        reason: "missing day",
    })?;
    if parts.next().is_some() || year_s.len() != 4 || month_s.len() != 2 || day_s.len() != 2 {
        return Err(CoreError::InvalidDomainData {
            field: "timestamp.date",
            reason: "date must follow YYYY-MM-DD format",
        });
    }
    let year: i64 = year_s.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.year",
        reason: "invalid integer year",
    })?;
    let month: u32 = month_s.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.month",
        reason: "invalid integer month",
    })?;
    let day: u32 = day_s.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.day",
        reason: "invalid integer day",
    })?;

    if !(1..=12).contains(&month) {
        return Err(CoreError::InvalidDomainData {
            field: "timestamp.month",
            reason: "month must be within 1..=12",
        });
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return Err(CoreError::InvalidDomainData {
            field: "timestamp.day",
            reason: "day out of range for month/year",
        });
    }
    Ok((year, month, day))
}

fn parse_time_hms(hms_part: &str) -> CoreResult<(u32, u32, u32)> {
    let mut parts = hms_part.split(':');
    let hour_s = parts.next().ok_or(CoreError::InvalidDomainData {
        field: "timestamp.time",
        reason: "missing hour",
    })?;
    let min_s = parts.next().ok_or(CoreError::InvalidDomainData {
        field: "timestamp.time",
        reason: "missing minute",
    })?;
    let sec_s = parts.next().ok_or(CoreError::InvalidDomainData {
        field: "timestamp.time",
        reason: "missing second",
    })?;
    if parts.next().is_some() || hour_s.len() != 2 || min_s.len() != 2 || sec_s.len() != 2 {
        return Err(CoreError::InvalidDomainData {
            field: "timestamp.time",
            reason: "time must follow HH:MM:SS format",
        });
    }
    let hour: u32 = hour_s.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.hour",
        reason: "invalid integer hour",
    })?;
    let minute: u32 = min_s.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.minute",
        reason: "invalid integer minute",
    })?;
    let second: u32 = sec_s.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.second",
        reason: "invalid integer second",
    })?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(CoreError::InvalidDomainData {
            field: "timestamp.time",
            reason: "time components out of range",
        });
    }
    Ok((hour, minute, second))
}

fn parse_fractional_nanos(frac: &str) -> CoreResult<u32> {
    if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidDomainData {
            field: "timestamp.fractional",
            reason: "fractional seconds must be 1..=9 ASCII digits",
        });
    }
    let parsed: u32 = frac.parse().map_err(|_| CoreError::InvalidDomainData {
        field: "timestamp.fractional",
        reason: "invalid fractional seconds",
    })?;
    let scale = 10_u32.pow(9 - frac.len() as u32);
    Ok(parsed * scale)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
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

// Howard Hinnant's civil-from-days / days-from-civil algorithms (public domain).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

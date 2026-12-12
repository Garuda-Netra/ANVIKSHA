//! Validated, type-safe search inputs with PII-redacted Debug formatting.

use std::fmt;
use std::net::IpAddr;

use anviksha_core::{CaseId, EvidenceId};

use crate::error::{ConnectorError, ConnectorResult};

/// Discriminant identifying the supported search input categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SearchInputKind {
    Username,
    Email,
    PhoneNumber,
    ProfileUrl,
    PostUrl,
    Domain,
    IpAddress,
    EvidenceReference,
    CveId,
}

impl SearchInputKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Username => "USERNAME",
            Self::Email => "EMAIL",
            Self::PhoneNumber => "PHONE_NUMBER",
            Self::ProfileUrl => "PROFILE_URL",
            Self::PostUrl => "POST_URL",
            Self::Domain => "DOMAIN",
            Self::IpAddress => "IP_ADDRESS",
            Self::EvidenceReference => "EVIDENCE_REFERENCE",
            Self::CveId => "CVE_ID",
        }
    }
}

/// Typed search input preserving raw original values and preventing cross-type confusion.
///
/// `Debug` redacts personal identifiers (`Username`, `Email`, `PhoneNumber`, `ProfileUrl`,
/// `PostUrl`) to reduce accidental PII leakage in logs.
#[derive(Clone, PartialEq, Eq)]
pub enum SearchInput {
    Username {
        raw: String,
        normalized: String,
    },
    Email {
        raw: String,
        normalized: String,
    },
    PhoneNumber {
        raw: String,
        e164: Option<String>,
    },
    ProfileUrl(String),
    PostUrl(String),
    Domain {
        raw: String,
        normalized: String,
    },
    IpAddress(IpAddr),
    EvidenceReference {
        evidence_id: EvidenceId,
        expected_case_id: Option<CaseId>,
    },
    CveId(String),
}

impl fmt::Debug for SearchInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Username { .. } => f.write_str("SearchInput::Username([REDACTED])"),
            Self::Email { .. } => f.write_str("SearchInput::Email([REDACTED])"),
            Self::PhoneNumber { .. } => f.write_str("SearchInput::PhoneNumber([REDACTED])"),
            Self::ProfileUrl(_) => f.write_str("SearchInput::ProfileUrl([REDACTED])"),
            Self::PostUrl(_) => f.write_str("SearchInput::PostUrl([REDACTED])"),
            Self::Domain { normalized, .. } => f
                .debug_tuple("SearchInput::Domain")
                .field(normalized)
                .finish(),
            Self::IpAddress(ip) => f.debug_tuple("SearchInput::IpAddress").field(ip).finish(),
            Self::EvidenceReference {
                evidence_id,
                expected_case_id,
            } => f
                .debug_struct("SearchInput::EvidenceReference")
                .field("evidence_id", evidence_id)
                .field("expected_case_id", expected_case_id)
                .finish(),
            Self::CveId(cve) => f.debug_tuple("SearchInput::CveId").field(cve).finish(),
        }
    }
}

impl SearchInput {
    pub const fn kind(&self) -> SearchInputKind {
        match self {
            Self::Username { .. } => SearchInputKind::Username,
            Self::Email { .. } => SearchInputKind::Email,
            Self::PhoneNumber { .. } => SearchInputKind::PhoneNumber,
            Self::ProfileUrl(_) => SearchInputKind::ProfileUrl,
            Self::PostUrl(_) => SearchInputKind::PostUrl,
            Self::Domain { .. } => SearchInputKind::Domain,
            Self::IpAddress(_) => SearchInputKind::IpAddress,
            Self::EvidenceReference { .. } => SearchInputKind::EvidenceReference,
            Self::CveId(_) => SearchInputKind::CveId,
        }
    }

    /// Parses a validated username handle (rejects URLs, emails, and path separators).
    pub fn username(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        let orig = raw.as_ref().trim();
        if orig.is_empty() || orig.len() > 64 {
            return Err(ConnectorError::InvalidInput {
                field: "username",
                reason: "username must be 1..=64 characters",
            });
        }
        if orig.contains('@')
            || orig.contains("://")
            || orig.contains('/')
            || orig.contains('\\')
            || orig.chars().any(char::is_whitespace)
            || orig.chars().any(char::is_control)
        {
            return Err(ConnectorError::InvalidInput {
                field: "username",
                reason: "username cannot contain '@', URL separators, whitespace, or control chars",
            });
        }
        Ok(Self::Username {
            raw: orig.to_owned(),
            normalized: orig.to_ascii_lowercase(),
        })
    }

    /// Parses a validated email address without converting from other input kinds.
    pub fn email(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        let orig = raw.as_ref().trim();
        if orig.is_empty() || orig.len() > 254 || orig.chars().any(char::is_whitespace) {
            return Err(ConnectorError::InvalidInput {
                field: "email",
                reason: "email must be 1..=254 non-whitespace characters",
            });
        }
        let (local, domain) = orig.split_once('@').ok_or(ConnectorError::InvalidInput {
            field: "email",
            reason: "email must contain '@'",
        })?;
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err(ConnectorError::InvalidInput {
                field: "email",
                reason: "email local or domain portion is invalid",
            });
        }
        Ok(Self::Email {
            raw: orig.to_owned(),
            normalized: format!("{local}@{}", domain.to_ascii_lowercase()),
        })
    }

    /// Parses a phone number, preserving raw form and extracting E.164 only when `+` prefix is present.
    pub fn phone_number(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        let orig = raw.as_ref().trim();
        if orig.is_empty() || orig.len() > 32 || orig.chars().any(char::is_control) {
            return Err(ConnectorError::InvalidInput {
                field: "phone_number",
                reason: "phone number must be 1..=32 printable characters",
            });
        }
        let allowed = orig
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b' ' | b'(' | b')' | b'.'));
        if !allowed {
            return Err(ConnectorError::InvalidInput {
                field: "phone_number",
                reason: "phone number contains unsupported characters",
            });
        }
        let digits: String = orig.chars().filter(char::is_ascii_digit).collect();
        if !(7..=15).contains(&digits.len()) {
            return Err(ConnectorError::InvalidInput {
                field: "phone_number",
                reason: "phone number must contain between 7 and 15 digits",
            });
        }
        let e164 = if orig.starts_with('+') {
            Some(format!("+{digits}"))
        } else {
            None
        };
        Ok(Self::PhoneNumber {
            raw: orig.to_owned(),
            e164,
        })
    }

    pub fn profile_url(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        validate_http_url(raw.as_ref(), "profile_url").map(Self::ProfileUrl)
    }

    pub fn post_url(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        validate_http_url(raw.as_ref(), "post_url").map(Self::PostUrl)
    }

    pub fn domain(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        let orig = raw.as_ref().trim();
        let trimmed = orig.trim_end_matches('.');
        if trimmed.is_empty()
            || trimmed.len() > 253
            || !trimmed.contains('.')
            || trimmed.parse::<IpAddr>().is_ok()
        {
            return Err(ConnectorError::InvalidInput {
                field: "domain",
                reason: "domain must be a valid DNS hostname (not an IP or URL)",
            });
        }
        let valid_labels = trimmed.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !valid_labels {
            return Err(ConnectorError::InvalidInput {
                field: "domain",
                reason: "domain contains invalid DNS labels",
            });
        }
        Ok(Self::Domain {
            raw: orig.to_owned(),
            normalized: trimmed.to_ascii_lowercase(),
        })
    }

    pub fn ip_address(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        let trimmed = raw.as_ref().trim();
        let ip: IpAddr = trimmed.parse().map_err(|_| ConnectorError::InvalidInput {
            field: "ip_address",
            reason: "invalid IPv4 or IPv6 address",
        })?;
        Ok(Self::IpAddress(ip))
    }

    pub fn evidence_reference(evidence_id: EvidenceId, expected_case_id: Option<CaseId>) -> Self {
        Self::EvidenceReference {
            evidence_id,
            expected_case_id,
        }
    }

    pub fn cve_id(raw: impl AsRef<str>) -> ConnectorResult<Self> {
        let upper = raw.as_ref().trim().to_ascii_uppercase();
        let rest = upper
            .strip_prefix("CVE-")
            .ok_or(ConnectorError::InvalidInput {
                field: "cve_id",
                reason: "CVE identifier must start with CVE-",
            })?;
        let (year, seq) = rest.split_once('-').ok_or(ConnectorError::InvalidInput {
            field: "cve_id",
            reason: "CVE identifier must follow CVE-YYYY-NNNN format",
        })?;
        if year.len() != 4
            || !year.bytes().all(|b| b.is_ascii_digit())
            || seq.len() < 4
            || seq.len() > 10
            || !seq.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ConnectorError::InvalidInput {
                field: "cve_id",
                reason: "CVE identifier year or sequence number is malformed",
            });
        }
        Ok(Self::CveId(upper))
    }
}

fn validate_http_url(raw: &str, field: &'static str) -> ConnectorResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err(ConnectorError::InvalidInput {
            field,
            reason: "URL cannot be empty or contain whitespace",
        });
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| ConnectorError::InvalidInput {
        field,
        reason: "malformed URL",
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ConnectorError::InvalidInput {
            field,
            reason: "URL must use http:// or https:// with a valid host",
        });
    }
    Ok(trimmed.to_owned())
}

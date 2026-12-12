//! Input types and domain-backed validation for CLI search workflows.
//!
//! Delegates all syntax and invariant rules directly to `anviksha_connectors::SearchInput`
//! so the CLI never diverges from core/engine domain validation.

use std::fmt;

use anviksha_connectors::SearchInput;

use crate::error::{CliError, CliResult};

/// Supported input types inside Option 1 (Normal Search).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NormalInputKind {
    PhoneNumber,
    Email,
    Username,
    ProfileUrl,
    PostUrl,
}

pub const NORMAL_INPUT_KINDS: [NormalInputKind; 5] = [
    NormalInputKind::PhoneNumber,
    NormalInputKind::Email,
    NormalInputKind::Username,
    NormalInputKind::ProfileUrl,
    NormalInputKind::PostUrl,
];

impl NormalInputKind {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::PhoneNumber => "Phone Number",
            Self::Email => "Email Address",
            Self::Username => "Username",
            Self::ProfileUrl => "Profile URL",
            Self::PostUrl => "Post URL",
        }
    }

    pub const fn prompt_hint(&self) -> &'static str {
        match self {
            Self::PhoneNumber => "Enter phone number (e.g. +14155552671): ",
            Self::Email => "Enter email address (e.g. target@example.org): ",
            Self::Username => "Enter username handle (without '@' or URL): ",
            Self::ProfileUrl => "Enter public profile URL (http:// or https://): ",
            Self::PostUrl => "Enter public post URL (http:// or https://): ",
        }
    }
}

/// Supported input categories across Deep Search and Advanced Deep Search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedInputKind {
    ProfileUrl,
    PostUrl,
    Username,
    Email,
    Domain,
    IpAddress,
    CveId,
}

impl ExtendedInputKind {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::ProfileUrl => "Profile URL",
            Self::PostUrl => "Post URL",
            Self::Username => "Username",
            Self::Email => "Email Address",
            Self::Domain => "Domain",
            Self::IpAddress => "IP Address",
            Self::CveId => "CVE Identifier",
        }
    }
}

/// Validated search input wrapper keeping sensitive target text redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedCliInput {
    pub label: &'static str,
    pub redacted_preview: String,
    pub domain_input: SearchInput,
}

impl fmt::Debug for ValidatedCliInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedCliInput")
            .field("label", &self.label)
            .field("redacted_preview", &self.redacted_preview)
            .field("domain_input", &self.domain_input)
            .finish()
    }
}

/// Validates a Normal Search input using `anviksha_connectors::SearchInput`.
pub fn validate_normal_input(kind: NormalInputKind, raw: &str) -> CliResult<ValidatedCliInput> {
    let res = match kind {
        NormalInputKind::PhoneNumber => SearchInput::phone_number(raw),
        NormalInputKind::Email => SearchInput::email(raw),
        NormalInputKind::Username => SearchInput::username(raw),
        NormalInputKind::ProfileUrl => SearchInput::profile_url(raw),
        NormalInputKind::PostUrl => SearchInput::post_url(raw),
    };

    let domain_input = res.map_err(|_| CliError::InvalidInput {
        field: kind.label(),
        reason: invalid_reason_for_normal_kind(kind),
    })?;

    Ok(ValidatedCliInput {
        label: kind.label(),
        redacted_preview: mask_sensitive_value(kind.label(), raw),
        domain_input,
    })
}

/// Validates Deep Search or Advanced Deep Search target input via `SearchInput`.
pub fn validate_extended_input(kind: ExtendedInputKind, raw: &str) -> CliResult<ValidatedCliInput> {
    let res = match kind {
        ExtendedInputKind::ProfileUrl => SearchInput::profile_url(raw),
        ExtendedInputKind::PostUrl => SearchInput::post_url(raw),
        ExtendedInputKind::Username => SearchInput::username(raw),
        ExtendedInputKind::Email => SearchInput::email(raw),
        ExtendedInputKind::Domain => SearchInput::domain(raw),
        ExtendedInputKind::IpAddress => SearchInput::ip_address(raw),
        ExtendedInputKind::CveId => SearchInput::cve_id(raw),
    };

    let domain_input = res.map_err(|_| CliError::InvalidInput {
        field: kind.label(),
        reason: "value failed domain format validation",
    })?;

    Ok(ValidatedCliInput {
        label: kind.label(),
        redacted_preview: mask_sensitive_value(kind.label(), raw),
        domain_input,
    })
}

const fn invalid_reason_for_normal_kind(kind: NormalInputKind) -> &'static str {
    match kind {
        NormalInputKind::PhoneNumber => {
            "phone number must contain 7 to 15 digits with valid numeric separators"
        }
        NormalInputKind::Email => "email must be 1..=254 characters in valid local@domain format",
        NormalInputKind::Username => {
            "username must be 1..=64 characters without '@', spaces, or URL slashes"
        }
        NormalInputKind::ProfileUrl => {
            "profile URL must be a valid http:// or https:// URL without spaces"
        }
        NormalInputKind::PostUrl => {
            "post URL must be a valid http:// or https:// URL without spaces"
        }
    }
}

/// Produces a minimal masked preview for confirmation prompts without printing full PII/secrets.
pub fn mask_sensitive_value(label: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    match label {
        "Email Address" => {
            if let Some((local, domain)) = trimmed.split_once('@') {
                let first = local.chars().next().unwrap_or('*');
                format!("{first}***@{domain}")
            } else {
                "[REDACTED-EMAIL]".to_owned()
            }
        }
        "Phone Number" => {
            let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
            let suffix: String = digits
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("***{suffix}")
        }
        "Username" => {
            let chars: Vec<char> = trimmed.chars().collect();
            match chars.len() {
                0 => "[empty]".to_owned(),
                1..=2 => format!("{}*", chars[0]),
                n => format!("{}***{}", chars[0], chars[n - 1]),
            }
        }
        "Profile URL" | "Post URL" => {
            if let Some((scheme, rest)) = trimmed.split_once("://") {
                let host = rest.split('/').next().unwrap_or("host");
                format!("{scheme}://{host}/<path>")
            } else {
                "[REDACTED-URL]".to_owned()
            }
        }
        _ => trimmed.to_owned(),
    }
}

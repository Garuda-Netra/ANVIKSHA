//! Strongly typed domain identifiers and cryptographic digest primitives.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{CoreError, CoreResult};

const MAX_ID_LEN: usize = 128;

fn validate_identifier_str(raw: &str, kind: &'static str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "identifier cannot be empty or whitespace",
        });
    }
    if trimmed.len() > MAX_ID_LEN {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "identifier exceeds maximum length of 128 bytes",
        });
    }
    if trimmed.contains("..") {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "identifier must not contain path traversal sequences",
        });
    }
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !valid_chars {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "identifier may contain only ASCII letters, digits, '-', '_', '.', or ':'",
        });
    }
    Ok(trimmed.to_owned())
}

macro_rules! define_typed_id {
    ($(#[$meta:meta])* $name:ident, $kind:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        pub struct $name(String);

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }

        impl $name {
            /// Parses and validates a typed identifier.
            pub fn new(raw: impl AsRef<str>) -> CoreResult<Self> {
                validate_identifier_str(raw.as_ref(), $kind).map(Self)
            }

            /// Returns the validated identifier as a string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_typed_id!(
    /// Unique identifier for an investigator account.
    InvestigatorId,
    "investigator"
);

define_typed_id!(
    /// Unique identifier for an investigation case boundary.
    CaseId,
    "case"
);

define_typed_id!(
    /// Unique identifier for an investigation execution job.
    InvestigationId,
    "investigation"
);

define_typed_id!(
    /// Unique identifier for an individual evidentiary finding.
    FindingId,
    "finding"
);

define_typed_id!(
    /// Unique identifier for an evidence artifact record.
    EvidenceId,
    "evidence"
);

define_typed_id!(
    /// Unique identifier for a platform connector or intelligence source.
    SourceId,
    "source"
);

/// Validated lowercase 64-character hexadecimal SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Sha256Digest(String);

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl Sha256Digest {
    /// Parses and normalizes a 64-character hexadecimal SHA-256 digest.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let trimmed = raw.trim();
        if trimmed.len() != 64 {
            return Err(CoreError::InvalidIdentifier {
                kind: "sha256",
                reason: "SHA-256 digest must be exactly 64 hexadecimal characters",
            });
        }
        if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::InvalidIdentifier {
                kind: "sha256",
                reason: "SHA-256 digest must contain only hexadecimal characters",
            });
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the normalized lowercase hex digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

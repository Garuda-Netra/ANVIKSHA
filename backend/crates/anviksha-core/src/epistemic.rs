//! Epistemic verification statuses, confidence levels, severity, and data origins.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Verification status attached to every ANVIKSHA finding.
///
/// `NOT_FOUND` must never be interpreted as proof of non-existence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FindingStatus {
    /// Authoritatively or cryptographically verified from a trusted source.
    Verified,
    /// Publicly retrieved and recorded from an observed response or artifact.
    Observed,
    /// Source was queried cleanly and returned no match (does not prove absence).
    NotFound,
    /// Access was blocked by authentication, paywall, privacy controls, or anti-bot gates.
    Restricted,
    /// Source or connector could not be queried (timeout, outage, missing API key).
    Unavailable,
}

impl FindingStatus {
    /// Returns the canonical status label.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Observed => "OBSERVED",
            Self::NotFound => "NOT_FOUND",
            Self::Restricted => "RESTRICTED",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    /// Always returns `false`: ANVIKSHA never treats `NOT_FOUND` (or any status)
    /// as conclusive proof that an entity or record does not exist.
    pub const fn proves_non_existence(&self) -> bool {
        false
    }

    /// Returns true when the status asserts retrieved content (`Verified` or `Observed`).
    pub const fn asserts_data_presence(&self) -> bool {
        matches!(self, Self::Verified | Self::Observed)
    }
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Qualitative confidence tier for a finding or correlation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ConfidenceLevel {
    Unknown,
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// Confidence tier paired with a mandatory human-readable rationale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidenceAssessment {
    level: ConfidenceLevel,
    rationale: String,
}

impl ConfidenceAssessment {
    /// Creates a validated confidence assessment with an explicit rationale.
    pub fn new(level: ConfidenceLevel, rationale: impl AsRef<str>) -> CoreResult<Self> {
        let trimmed = rationale.as_ref().trim();
        if trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "ConfidenceAssessment",
                field: "rationale",
            });
        }
        Ok(Self {
            level,
            rationale: trimmed.to_owned(),
        })
    }

    pub fn level(&self) -> ConfidenceLevel {
        self.level
    }

    pub fn rationale(&self) -> &str {
        &self.rationale
    }
}

/// Risk / impact severity level (primarily for security & vulnerability findings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SeverityLevel {
    Unknown,
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityLevel {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Informational => "INFORMATIONAL",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// High-level boundary separating public OSINT from authorized private evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvidenceClassification {
    PublicOsint,
    AuthorizedPrivate,
}

/// Specific provenance origin of collected data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataOrigin {
    /// Openly accessible web page or public feed without authentication.
    PublicWeb,
    /// Open technical registry (DNS, RDAP, WHOIS, CT logs, NVD, OpenPGP).
    PublicRegistry,
    /// Authenticated API authorized by investigator or account owner.
    AuthorizedApi,
    /// Export archive provided directly by the account owner.
    AccountOwnerExport,
    /// Legally obtained / submitted evidentiary record.
    LegalSubmission,
}

impl DataOrigin {
    /// Maps the specific origin into the strict Public OSINT vs. Authorized Private boundary.
    pub const fn classification(&self) -> EvidenceClassification {
        match self {
            Self::PublicWeb | Self::PublicRegistry => EvidenceClassification::PublicOsint,
            Self::AuthorizedApi | Self::AccountOwnerExport | Self::LegalSubmission => {
                EvidenceClassification::AuthorizedPrivate
            }
        }
    }

    pub const fn is_public(&self) -> bool {
        matches!(self.classification(), EvidenceClassification::PublicOsint)
    }

    pub const fn is_authorized_private(&self) -> bool {
        matches!(
            self.classification(),
            EvidenceClassification::AuthorizedPrivate
        )
    }
}

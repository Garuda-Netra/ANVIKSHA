//! # `anviksha-core` — Canonical Domain & Evidentiary Layer
//!
//! ## Purpose
//!
//! `anviksha-core` defines the shared, side-effect-free domain primitives for **ANVIKSHA (अन्वीक्षा)**.
//! It enforces evidentiary integrity, strict provenance tracking, explicit epistemic statuses,
//! typed identifiers, and lifecycle state machines without coupling to any database, network client,
//! CLI framework, or web server.
//!
//! ## Main Domain Types
//!
//! - **Identifiers ([`ids`]):** [`InvestigatorId`], [`CaseId`], [`InvestigationId`],
//!   [`FindingId`], [`EvidenceId`], [`SourceId`], and [`Sha256Digest`].
//! - **Time & Provenance ([`time`]):** [`Timestamp`], [`TimezoneInfo`], [`SourceTimestamp`],
//!   and [`TimestampUnavailableReason`].
//! - **Identities & Lifecycles ([`identity`]):** [`InvestigatorIdentity`], [`InvestigatorRole`],
//!   [`CaseIdentity`], [`CaseStatus`], [`InvestigationIdentity`], [`InvestigationMode`], and
//!   [`InvestigationStatus`].
//! - **Epistemic Semantics ([`epistemic`]):** [`FindingStatus`] (`VERIFIED`, `OBSERVED`,
//!   `NOT_FOUND`, `RESTRICTED`, `UNAVAILABLE`), [`ConfidenceAssessment`], [`ConfidenceLevel`],
//!   [`SeverityLevel`], [`DataOrigin`], and [`EvidenceClassification`].
//! - **Evidence & Source Metadata ([`evidence`]):** [`SourceReference`], [`SourceLocator`],
//!   [`EvidenceReference`], [`EvidenceCaptureState`], and [`CollectionMetadata`].
//! - **Findings Aggregate ([`finding`]):** [`Finding`], [`FindingSpec`], [`FindingType`],
//!   [`FindingPayload`], [`FindingAttribute`], and [`AttributeValue`].
//! - **Errors ([`error`]):** [`CoreError`] and [`CoreResult`].
//!
//! ## How Other Crates Should Use These Types
//!
//! - `anviksha-connectors` constructs [`SourceReference`], [`CollectionMetadata`], and [`Finding`]
//!   values after raw bytes are hashed and persisted by `anviksha-evidence`.
//! - `anviksha-storage` maps these validated types into PostgreSQL or SQLite records while keeping
//!   `PublicOsint` and `AuthorizedPrivate` classifications explicit.
//! - `anviksha-engine`, `anviksha-intel`, `anviksha-reports`, `anviksha-api`, and `anviksha-cli`
//!   exchange these strongly typed domain records rather than raw unvalidated strings.
//!
//! ## Valid vs. Invalid Domain States
//!
//! ```rust
//! use anviksha_core::{
//!     CaseId, CaseStatus, CollectionMetadata, ConfidenceAssessment, ConfidenceLevel,
//!     DataOrigin, EvidenceId, EvidenceReference, Finding, FindingId, FindingPayload,
//!     FindingSpec, FindingStatus, FindingType, InvestigationId, InvestigationMode,
//!     InvestigatorId, SeverityLevel, Sha256Digest, SourceId, SourceLocator,
//!     SourceReference, SourceTimestamp, Timestamp, TimezoneInfo,
//! };
//!
//! let collected_at = Timestamp::parse_utc_rfc3339("2026-12-11T12:00:00Z").unwrap();
//! let source_ts = SourceTimestamp::available(
//!     Timestamp::parse_utc_rfc3339("2026-12-10T08:30:00Z").unwrap(),
//!     TimezoneInfo::Utc,
//!     Some("2026-12-10T08:30:00Z"),
//! ).unwrap();
//! let digest = Sha256Digest::parse(
//!     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
//! ).unwrap();
//!
//! // Valid state: OBSERVED finding backed by captured SHA-256 evidence.
//! let valid = Finding::try_new(FindingSpec {
//!     id: FindingId::new("fnd-001").unwrap(),
//!     case_id: CaseId::new("case-001").unwrap(),
//!     finding_type: FindingType::DomainRecord,
//!     source: SourceReference::new(
//!         SourceId::new("rdap").unwrap(),
//!         "ICANN RDAP",
//!         SourceLocator::url("https://rdap.example.org/domain/example.com").unwrap(),
//!         DataOrigin::PublicRegistry,
//!     ).unwrap(),
//!     collection: CollectionMetadata::new(
//!         collected_at,
//!         InvestigatorId::new("inv-01").unwrap(),
//!         InvestigationId::new("job-01").unwrap(),
//!         InvestigationMode::NormalSearch,
//!         source_ts,
//!         "0.1.0",
//!     ).unwrap(),
//!     confidence: ConfidenceAssessment::new(
//!         ConfidenceLevel::High,
//!         "Authoritative RDAP JSON response archived",
//!     ).unwrap(),
//!     evidence: EvidenceReference::captured(
//!         EvidenceId::new("ev-001").unwrap(),
//!         digest,
//!         1024,
//!         Some("application/rdap+json"),
//!         None,
//!     ).unwrap(),
//!     status: FindingStatus::Observed,
//!     severity: SeverityLevel::Informational,
//!     payload: FindingPayload::Present {
//!         summary: "RDAP registration metadata observed".to_owned(),
//!         attributes: Vec::new(),
//!     },
//! });
//! assert!(valid.is_ok());
//!
//! // Invalid state: CaseStatus cannot transition from Archived back to Active.
//! assert!(CaseStatus::Archived.transition_to(CaseStatus::Active).is_err());
//! ```

pub mod epistemic;
pub mod error;
pub mod evidence;
pub mod finding;
pub mod identity;
pub mod ids;
pub mod time;

pub use epistemic::{
    ConfidenceAssessment, ConfidenceLevel, DataOrigin, EvidenceClassification, FindingStatus,
    SeverityLevel,
};
pub use error::{CoreError, CoreResult};
pub use evidence::{
    CollectionMetadata, EvidenceCaptureState, EvidenceReference, SourceLocator, SourceReference,
};
pub use finding::{
    AttributeValue, Finding, FindingAttribute, FindingPayload, FindingSpec, FindingType,
};
pub use identity::{
    CaseIdentity, CaseStatus, InvestigationIdentity, InvestigationMode, InvestigationStatus,
    InvestigatorIdentity, InvestigatorRole,
};
pub use ids::{
    CaseId, EvidenceId, FindingId, InvestigationId, InvestigatorId, Sha256Digest, SourceId,
};
pub use time::{SourceTimestamp, Timestamp, TimestampUnavailableReason, TimezoneInfo};

/// Official platform identity constants.
pub const PLATFORM_NAME: &str = "ANVIKSHA";
pub const PLATFORM_NAME_DEVANAGARI: &str = "अन्वीक्षा";
pub const PLATFORM_TAGLINE: &str = "THE EYE OF INTELLIGENCE";
pub const PLATFORM_MOTTO: &str = "॥ सत्यस्य अन्वेषणम् ॥";
pub const PLATFORM_MOTTO_ENGLISH: &str = "The Pursuit of Truth.";

/// Lifecycle stage metadata for workspace crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrateStage {
    Scaffolded,
    DomainFoundation,
}

/// Metadata descriptor exposed by each ANVIKSHA workspace crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateDescriptor {
    pub name: &'static str,
    pub purpose: &'static str,
    pub stage: CrateStage,
}

/// Returns the canonical descriptor for `anviksha-core`.
pub fn crate_descriptor() -> CrateDescriptor {
    CrateDescriptor {
        name: "anviksha-core",
        purpose: "Canonical domain models, provenance, and epistemic status definitions",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest() -> Sha256Digest {
        Sha256Digest::parse("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
            .expect("valid sha256 hex")
    }

    fn sample_collection(source_timestamp: SourceTimestamp) -> CollectionMetadata {
        let collected_at =
            Timestamp::parse_utc_rfc3339("2026-12-11T10:15:30Z").expect("valid utc timestamp");
        CollectionMetadata::new(
            collected_at,
            InvestigatorId::new("inv-001").expect("valid investigator id"),
            InvestigationId::new("job-001").expect("valid job id"),
            InvestigationMode::NormalSearch,
            source_timestamp,
            "0.1.0",
        )
        .expect("valid collection metadata")
    }

    fn sample_public_source() -> SourceReference {
        SourceReference::new(
            SourceId::new("rdap-iana").expect("valid source id"),
            "RDAP Registry",
            SourceLocator::url("https://rdap.example.org/domain/example.com").expect("valid url"),
            DataOrigin::PublicRegistry,
        )
        .expect("valid source reference")
    }

    #[test]
    fn identity_constants_and_descriptor_remain_intact() {
        assert_eq!(PLATFORM_NAME, "ANVIKSHA");
        assert_eq!(PLATFORM_NAME_DEVANAGARI, "अन्वीक्षा");
        assert_eq!(PLATFORM_TAGLINE, "THE EYE OF INTELLIGENCE");
        assert_eq!(PLATFORM_MOTTO, "॥ सत्यस्य अन्वेषणम् ॥");
        assert_eq!(crate_descriptor().stage, CrateStage::DomainFoundation);
    }

    #[test]
    fn identifiers_enforce_format_and_reject_traversal() {
        assert!(CaseId::new("case-2026_01").is_ok());
        assert!(matches!(
            CaseId::new("   "),
            Err(CoreError::InvalidIdentifier { kind: "case", .. })
        ));
        assert!(matches!(
            CaseId::new("../escape"),
            Err(CoreError::InvalidIdentifier { kind: "case", .. })
        ));
        assert!(matches!(
            FindingId::new("bad/slash"),
            Err(CoreError::InvalidIdentifier {
                kind: "finding",
                ..
            })
        ));
        let too_long = "a".repeat(129);
        assert!(matches!(
            EvidenceId::new(&too_long),
            Err(CoreError::InvalidIdentifier {
                kind: "evidence",
                ..
            })
        ));

        let normalized = sample_digest();
        assert_eq!(
            normalized.as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(Sha256Digest::parse("abcd").is_err());
        assert!(Sha256Digest::parse(&"g".repeat(64)).is_err());
    }

    #[test]
    fn timestamps_parse_roundtrip_and_handle_explicit_unavailability() {
        let ts = Timestamp::parse_utc_rfc3339("2024-02-29T23:59:59.123000000Z")
            .expect("leap day should parse");
        assert_eq!(ts.to_rfc3339(), "2024-02-29T23:59:59.123000000Z");

        assert!(Timestamp::parse_utc_rfc3339("2025-02-29T00:00:00Z").is_err());
        assert!(Timestamp::parse_utc_rfc3339("2026-12-11T10:00:00").is_err());
        assert!(TimezoneInfo::fixed_offset_minutes(330).is_ok());
        assert!(TimezoneInfo::fixed_offset_minutes(900).is_err());

        let unavailable =
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
        assert!(matches!(
            unavailable,
            SourceTimestamp::Unavailable {
                reason: TimestampUnavailableReason::NotExposedBySource
            }
        ));
    }

    #[test]
    fn case_and_investigation_state_machines_enforce_valid_transitions() {
        let ts = Timestamp::parse_utc_rfc3339("2026-12-11T09:00:00Z").expect("valid timestamp");
        let lead = InvestigatorId::new("inv-lead").expect("valid id");
        let mut case = CaseIdentity::new(
            CaseId::new("case-001").expect("valid id"),
            "ANV_2026_001",
            "Public Infrastructure Audit",
            lead.clone(),
            CaseStatus::Open,
            ts,
        )
        .expect("valid case");

        assert!(case.transition_status(CaseStatus::Active).is_ok());
        assert!(case.transition_status(CaseStatus::Closed).is_ok());
        assert!(case.transition_status(CaseStatus::Archived).is_ok());
        assert!(matches!(
            case.transition_status(CaseStatus::Active),
            Err(CoreError::InvalidStateTransition {
                entity: "CaseStatus",
                from: "ARCHIVED",
                to: "ACTIVE"
            })
        ));

        let mut job = InvestigationIdentity::new(
            InvestigationId::new("job-101").expect("valid id"),
            case.id().clone(),
            InvestigationMode::DeepSearch,
            lead,
            ts,
        );
        assert!(matches!(
            job.transition_status(InvestigationStatus::Completed),
            Err(CoreError::InvalidStateTransition {
                entity: "InvestigationStatus",
                from: "PENDING",
                to: "COMPLETED"
            })
        ));
        assert!(job.transition_status(InvestigationStatus::Running).is_ok());
        assert!(job
            .transition_status(InvestigationStatus::CompletedWithRestrictions)
            .is_ok());
        assert!(job.status().is_terminal());
    }

    #[test]
    fn not_found_never_proves_non_existence_and_origins_stay_distinct() {
        assert!(!FindingStatus::NotFound.proves_non_existence());
        assert!(!FindingStatus::NotFound.asserts_data_presence());
        assert!(DataOrigin::PublicWeb.is_public());
        assert!(!DataOrigin::PublicWeb.is_authorized_private());
        assert!(DataOrigin::AccountOwnerExport.is_authorized_private());
        assert!(DataOrigin::AuthorizedApi.is_authorized_private());
    }

    #[test]
    fn finding_enforces_epistemic_and_evidence_invariants() {
        let missing_payload = Finding::try_new(FindingSpec {
            id: FindingId::new("fnd-1").expect("id"),
            case_id: CaseId::new("case-1").expect("case"),
            finding_type: FindingType::Profile,
            source: sample_public_source(),
            collection: sample_collection(SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            )),
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Observed directly")
                .expect("confidence"),
            evidence: EvidenceReference::no_payload(
                EvidenceId::new("ev-1").expect("id"),
                "no capture",
            )
            .expect("no payload"),
            status: FindingStatus::Verified,
            severity: SeverityLevel::Informational,
            payload: FindingPayload::Present {
                summary: "Profile found".to_owned(),
                attributes: Vec::new(),
            },
        });
        assert!(matches!(
            missing_payload,
            Err(CoreError::InvalidDomainData {
                field: "finding.evidence",
                ..
            })
        ));

        let low_conf_verified = Finding::try_new(FindingSpec {
            id: FindingId::new("fnd-2").expect("id"),
            case_id: CaseId::new("case-1").expect("case"),
            finding_type: FindingType::Profile,
            source: sample_public_source(),
            collection: sample_collection(SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            )),
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Low, "Weak hint")
                .expect("confidence"),
            evidence: EvidenceReference::captured(
                EvidenceId::new("ev-2").expect("id"),
                sample_digest(),
                512,
                Some("application/json"),
                None,
            )
            .expect("captured"),
            status: FindingStatus::Verified,
            severity: SeverityLevel::Informational,
            payload: FindingPayload::Present {
                summary: "Profile claimed verified".to_owned(),
                attributes: Vec::new(),
            },
        });
        assert!(matches!(
            low_conf_verified,
            Err(CoreError::InvalidDomainData {
                field: "finding.confidence",
                ..
            })
        ));

        let valid_restricted = Finding::try_new(FindingSpec {
            id: FindingId::new("fnd-3").expect("id"),
            case_id: CaseId::new("case-1").expect("case"),
            finding_type: FindingType::ReactionSummary,
            source: SourceReference::new(
                SourceId::new("social-export").expect("id"),
                "Account Owner Archive",
                SourceLocator::archive_entry("likes/liked_posts.json").expect("archive"),
                DataOrigin::AccountOwnerExport,
            )
            .expect("source"),
            collection: sample_collection(SourceTimestamp::unavailable(
                TimestampUnavailableReason::RestrictedBySource,
            )),
            confidence: ConfidenceAssessment::new(
                ConfidenceLevel::Medium,
                "Archive omits third-party reaction timestamps",
            )
            .expect("confidence"),
            evidence: EvidenceReference::no_payload(
                EvidenceId::new("ev-3").expect("id"),
                "Platform restricted third-party like identities",
            )
            .expect("no payload"),
            status: FindingStatus::Restricted,
            severity: SeverityLevel::Unknown,
            payload: FindingPayload::Restricted {
                reason: "Third-party liker list requires platform authorization".to_owned(),
                required_authorization: Some("Platform Official API".to_owned()),
            },
        })
        .expect("restricted finding should succeed");

        assert!(valid_restricted.is_authorized_private());
        assert!(!valid_restricted.is_public_osint());
        assert_eq!(valid_restricted.status(), FindingStatus::Restricted);
    }

    #[test]
    fn validation_rejects_blank_required_fields_safely() {
        assert!(matches!(
            InvestigatorIdentity::new(
                InvestigatorId::new("inv-1").expect("id"),
                "   ",
                None,
                InvestigatorRole::Analyst,
                true,
            ),
            Err(CoreError::MissingRequiredField {
                entity: "InvestigatorIdentity",
                field: "username",
            })
        ));

        assert!(matches!(
            FindingAttribute::new(
                "likes_count",
                AttributeValue::Unavailable {
                    reason: "   ".to_owned(),
                },
            ),
            Err(CoreError::MissingRequiredField {
                entity: "AttributeValue::Unavailable",
                field: "reason",
            })
        ));
    }
}

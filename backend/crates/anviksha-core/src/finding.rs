//! Investigation finding aggregate enforcing ANVIKSHA accuracy and provenance invariants.

use serde::{Deserialize, Serialize};

use crate::epistemic::{
    ConfidenceAssessment, ConfidenceLevel, EvidenceClassification, FindingStatus, SeverityLevel,
};
use crate::error::{CoreError, CoreResult};
use crate::evidence::{CollectionMetadata, EvidenceReference, SourceReference};
use crate::ids::{CaseId, FindingId};
use crate::time::Timestamp;

/// Canonical category of an investigation finding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FindingType {
    Profile,
    UsernameMatch,
    EmailIntelligence,
    PhoneIntelligence,
    Post,
    Comment,
    ReactionSummary,
    MediaAsset,
    DomainRecord,
    InfrastructureService,
    VulnerabilityMatch,
    IdentityCorrelation,
    HistoricalSnapshot,
    Custom(String),
}

impl FindingType {
    /// Creates a validated custom finding type label.
    pub fn custom(label: impl AsRef<str>) -> CoreResult<Self> {
        let trimmed = label.as_ref().trim();
        if trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "FindingType",
                field: "custom_label",
            });
        }
        Ok(Self::Custom(trimmed.to_owned()))
    }
}

/// Typed field value avoiding fabricated defaults when an attribute is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttributeValue {
    Text(String),
    Count(u64),
    Flag(bool),
    Timestamp(Timestamp),
    /// Explicitly records that an attribute was hidden, redacted, or absent.
    Unavailable {
        reason: String,
    },
}

/// Key-value attribute attached to an observed or verified finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingAttribute {
    key: String,
    value: AttributeValue,
}

impl FindingAttribute {
    pub fn new(key: impl AsRef<str>, value: AttributeValue) -> CoreResult<Self> {
        let k = key.as_ref().trim();
        if k.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "FindingAttribute",
                field: "key",
            });
        }
        if let AttributeValue::Unavailable { ref reason } = value {
            if reason.trim().is_empty() {
                return Err(CoreError::MissingRequiredField {
                    entity: "AttributeValue::Unavailable",
                    field: "reason",
                });
            }
        }
        Ok(Self {
            key: k.to_owned(),
            value,
        })
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn value(&self) -> &AttributeValue {
        &self.value
    }
}

/// Epistemically aligned payload carried by a `Finding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingPayload {
    /// Structured data retrieved and verified/observed from source.
    Present {
        summary: String,
        attributes: Vec<FindingAttribute>,
    },
    /// Query succeeded with zero match; explicitly not proof of non-existence.
    Absent { query_target: String },
    /// Access prevented by login gate, paywall, privacy setting, or anti-bot challenge.
    Restricted {
        reason: String,
        required_authorization: Option<String>,
    },
    /// Query could not complete due to outage, timeout, or unconfigured credential.
    Unavailable { reason: String },
}

/// Validated finding record enforcing provenance, status, confidence, and evidence invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    id: FindingId,
    case_id: CaseId,
    finding_type: FindingType,
    source: SourceReference,
    collection: CollectionMetadata,
    confidence: ConfidenceAssessment,
    evidence: EvidenceReference,
    status: FindingStatus,
    severity: SeverityLevel,
    payload: FindingPayload,
}

/// Input arguments for constructing a validated `Finding`.
#[derive(Debug, Clone)]
pub struct FindingSpec {
    pub id: FindingId,
    pub case_id: CaseId,
    pub finding_type: FindingType,
    pub source: SourceReference,
    pub collection: CollectionMetadata,
    pub confidence: ConfidenceAssessment,
    pub evidence: EvidenceReference,
    pub status: FindingStatus,
    pub severity: SeverityLevel,
    pub payload: FindingPayload,
}

impl Finding {
    /// Validates all domain and epistemic invariants before constructing a `Finding`.
    pub fn try_new(spec: FindingSpec) -> CoreResult<Self> {
        validate_status_and_payload(spec.status, &spec.payload)?;
        validate_status_and_confidence(spec.status, &spec.confidence)?;
        validate_status_and_evidence(spec.status, &spec.evidence)?;

        Ok(Self {
            id: spec.id,
            case_id: spec.case_id,
            finding_type: spec.finding_type,
            source: spec.source,
            collection: spec.collection,
            confidence: spec.confidence,
            evidence: spec.evidence,
            status: spec.status,
            severity: spec.severity,
            payload: spec.payload,
        })
    }

    pub fn id(&self) -> &FindingId {
        &self.id
    }

    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    pub fn finding_type(&self) -> &FindingType {
        &self.finding_type
    }

    pub fn source(&self) -> &SourceReference {
        &self.source
    }

    pub fn collection(&self) -> &CollectionMetadata {
        &self.collection
    }

    pub fn confidence(&self) -> &ConfidenceAssessment {
        &self.confidence
    }

    pub fn evidence(&self) -> &EvidenceReference {
        &self.evidence
    }

    pub fn status(&self) -> FindingStatus {
        self.status
    }

    pub fn severity(&self) -> SeverityLevel {
        self.severity
    }

    pub fn payload(&self) -> &FindingPayload {
        &self.payload
    }

    /// Distinguishes Public OSINT from Authorized Private evidence.
    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }

    pub const fn is_public_osint(&self) -> bool {
        self.source.data_origin().is_public()
    }

    pub const fn is_authorized_private(&self) -> bool {
        self.source.data_origin().is_authorized_private()
    }
}

fn validate_status_and_payload(status: FindingStatus, payload: &FindingPayload) -> CoreResult<()> {
    match (status, payload) {
        (
            FindingStatus::Verified | FindingStatus::Observed,
            FindingPayload::Present { summary, .. },
        ) => {
            if summary.trim().is_empty() {
                return Err(CoreError::MissingRequiredField {
                    entity: "FindingPayload::Present",
                    field: "summary",
                });
            }
            Ok(())
        }
        (FindingStatus::NotFound, FindingPayload::Absent { query_target }) => {
            if query_target.trim().is_empty() {
                return Err(CoreError::MissingRequiredField {
                    entity: "FindingPayload::Absent",
                    field: "query_target",
                });
            }
            Ok(())
        }
        (FindingStatus::Restricted, FindingPayload::Restricted { reason, .. }) => {
            if reason.trim().is_empty() {
                return Err(CoreError::MissingRequiredField {
                    entity: "FindingPayload::Restricted",
                    field: "reason",
                });
            }
            Ok(())
        }
        (FindingStatus::Unavailable, FindingPayload::Unavailable { reason }) => {
            if reason.trim().is_empty() {
                return Err(CoreError::MissingRequiredField {
                    entity: "FindingPayload::Unavailable",
                    field: "reason",
                });
            }
            Ok(())
        }
        _ => Err(CoreError::InvalidDomainData {
            field: "finding.payload",
            reason: "finding payload variant does not match the declared FindingStatus",
        }),
    }
}

fn validate_status_and_confidence(
    status: FindingStatus,
    confidence: &ConfidenceAssessment,
) -> CoreResult<()> {
    match status {
        FindingStatus::Verified => {
            if !matches!(
                confidence.level(),
                ConfidenceLevel::High | ConfidenceLevel::Medium
            ) {
                return Err(CoreError::InvalidDomainData {
                    field: "finding.confidence",
                    reason: "VERIFIED findings require High or Medium confidence",
                });
            }
            Ok(())
        }
        FindingStatus::Unavailable => {
            if confidence.level() == ConfidenceLevel::High {
                return Err(CoreError::InvalidDomainData {
                    field: "finding.confidence",
                    reason: "UNAVAILABLE findings cannot claim High confidence",
                });
            }
            Ok(())
        }
        FindingStatus::Observed | FindingStatus::NotFound | FindingStatus::Restricted => Ok(()),
    }
}

fn validate_status_and_evidence(
    status: FindingStatus,
    evidence: &EvidenceReference,
) -> CoreResult<()> {
    if status.asserts_data_presence() && !evidence.has_captured_payload() {
        return Err(CoreError::InvalidDomainData {
            field: "finding.evidence",
            reason: "VERIFIED and OBSERVED findings require a captured SHA-256 evidence payload",
        });
    }
    Ok(())
}

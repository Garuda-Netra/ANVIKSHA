//! Evidence-backed intelligence relationship and correlation classification primitives.

use std::fmt;

use anviksha_core::{
    CaseId, ConfidenceAssessment, DataOrigin, EvidenceClassification, EvidenceReference,
    SourceTimestamp,
};
use serde::Serialize;

use crate::entity::{validate_intel_id, EntityId};
use crate::error::{IntelError, IntelResult};

/// Strongly typed identifier for a directed intelligence relationship edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelationshipId(String);

impl RelationshipId {
    pub fn new(raw: impl AsRef<str>) -> IntelResult<Self> {
        validate_intel_id(raw.as_ref(), "RelationshipId").map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RelationshipId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Analytical classification attached to correlation assessments and derived relationships.
///
/// These are analytical assessments, never legal conclusions or proof of identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum CorrelationClassification {
    InsufficientEvidence,
    WeakIndicator,
    ConflictingEvidence,
    ModerateEvidence,
    StrongEvidence,
}

impl CorrelationClassification {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::StrongEvidence => "STRONG_EVIDENCE",
            Self::ModerateEvidence => "MODERATE_EVIDENCE",
            Self::WeakIndicator => "WEAK_INDICATOR",
            Self::InsufficientEvidence => "INSUFFICIENT_EVIDENCE",
            Self::ConflictingEvidence => "CONFLICTING_EVIDENCE",
        }
    }

    /// Always returns `false`: correlation assessments are analytical indicators, not legal proof.
    pub const fn is_legal_conclusion(&self) -> bool {
        false
    }

    /// Always returns `false`: correlation alone must never claim an identity is verified.
    pub const fn proves_verified_identity(&self) -> bool {
        false
    }
}

impl fmt::Display for CorrelationClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit relationship categories supported in the intelligence graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum RelationshipType {
    UsernameObservedOnProfile,
    ProfileLinkedToDomain,
    ProfilePublishedContent,
    EmailObservedInEvidence,
    PhoneObservedInEvidence,
    DomainResolvesToIp,
    ProfilesShareObservedAttribute,
    EntitySupportedByEvidence,
    OrganizationAssociatedWithDomain,
}

impl RelationshipType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UsernameObservedOnProfile => "USERNAME_OBSERVED_ON_PROFILE",
            Self::ProfileLinkedToDomain => "PROFILE_LINKED_TO_DOMAIN",
            Self::ProfilePublishedContent => "PROFILE_PUBLISHED_CONTENT",
            Self::EmailObservedInEvidence => "EMAIL_OBSERVED_IN_EVIDENCE",
            Self::PhoneObservedInEvidence => "PHONE_OBSERVED_IN_EVIDENCE",
            Self::DomainResolvesToIp => "DOMAIN_RESOLVES_TO_IP",
            Self::ProfilesShareObservedAttribute => "PROFILES_SHARE_OBSERVED_ATTRIBUTE",
            Self::EntitySupportedByEvidence => "ENTITY_SUPPORTED_BY_EVIDENCE",
            Self::OrganizationAssociatedWithDomain => "ORGANIZATION_ASSOCIATED_WITH_DOMAIN",
        }
    }
}

impl fmt::Display for RelationshipType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Specification for constructing a validated [`IntelRelationship`].
#[derive(Debug, Clone)]
pub struct RelationshipSpec {
    pub id: RelationshipId,
    pub case_id: CaseId,
    pub relationship_type: RelationshipType,
    pub source_entity_id: EntityId,
    pub target_entity_id: EntityId,
    pub evidence_refs: Vec<EvidenceReference>,
    pub confidence: ConfidenceAssessment,
    pub classification: CorrelationClassification,
    pub observed_at: SourceTimestamp,
    pub data_origins: Vec<DataOrigin>,
    pub explanation: String,
}

/// Evidence-backed directed relationship between two distinct entities within a single case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelRelationship {
    id: RelationshipId,
    case_id: CaseId,
    relationship_type: RelationshipType,
    source_entity_id: EntityId,
    target_entity_id: EntityId,
    evidence_refs: Vec<EvidenceReference>,
    confidence: ConfidenceAssessment,
    classification: CorrelationClassification,
    observed_at: SourceTimestamp,
    data_origins: Vec<DataOrigin>,
    explanation: String,
}

impl IntelRelationship {
    pub fn try_new(spec: RelationshipSpec) -> IntelResult<Self> {
        if spec.source_entity_id == spec.target_entity_id {
            return Err(IntelError::InvalidInput {
                entity: "IntelRelationship",
                field: "target_entity_id",
                reason: "relationship cannot link an entity to itself",
            });
        }
        if spec.evidence_refs.is_empty() {
            return Err(IntelError::MissingEvidence {
                entity: "IntelRelationship",
                reason: "every relationship must be traceable to at least one supporting evidence reference",
            });
        }
        if spec.data_origins.is_empty() {
            return Err(IntelError::InvalidInput {
                entity: "IntelRelationship",
                field: "data_origins",
                reason: "at least one DataOrigin must be preserved",
            });
        }
        let explanation = spec.explanation.trim();
        if explanation.is_empty() {
            return Err(IntelError::InvalidInput {
                entity: "IntelRelationship",
                field: "explanation",
                reason: "relationship requires a non-empty analytical explanation",
            });
        }

        let mut dedup_origins = Vec::new();
        for origin in spec.data_origins {
            if !dedup_origins.contains(&origin) {
                dedup_origins.push(origin);
            }
        }

        Ok(Self {
            id: spec.id,
            case_id: spec.case_id,
            relationship_type: spec.relationship_type,
            source_entity_id: spec.source_entity_id,
            target_entity_id: spec.target_entity_id,
            evidence_refs: spec.evidence_refs,
            confidence: spec.confidence,
            classification: spec.classification,
            observed_at: spec.observed_at,
            data_origins: dedup_origins,
            explanation: explanation.to_owned(),
        })
    }

    pub fn id(&self) -> &RelationshipId {
        &self.id
    }

    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    pub const fn relationship_type(&self) -> RelationshipType {
        self.relationship_type
    }

    pub fn source_entity_id(&self) -> &EntityId {
        &self.source_entity_id
    }

    pub fn target_entity_id(&self) -> &EntityId {
        &self.target_entity_id
    }

    pub fn evidence_refs(&self) -> &[EvidenceReference] {
        &self.evidence_refs
    }

    pub fn confidence(&self) -> &ConfidenceAssessment {
        &self.confidence
    }

    pub const fn classification(&self) -> CorrelationClassification {
        self.classification
    }

    pub fn observed_at(&self) -> &SourceTimestamp {
        &self.observed_at
    }

    pub fn data_origins(&self) -> &[DataOrigin] {
        &self.data_origins
    }

    /// Preserves `AuthorizedPrivate` whenever any contributing source is non-public.
    pub fn evidence_classification(&self) -> EvidenceClassification {
        if self.data_origins.iter().any(|o| o.is_authorized_private()) {
            EvidenceClassification::AuthorizedPrivate
        } else {
            EvidenceClassification::PublicOsint
        }
    }

    pub fn has_mixed_origins(&self) -> bool {
        let has_pub = self.data_origins.iter().any(|o| o.is_public());
        let has_priv = self.data_origins.iter().any(|o| o.is_authorized_private());
        has_pub && has_priv
    }

    pub fn explanation(&self) -> &str {
        &self.explanation
    }
}

//! Evidence-backed intelligence relationship and correlation classification primitives.

use std::fmt;

use anviksha_core::{
    CaseId, ConfidenceAssessment, DataOrigin, EvidenceClassification, EvidenceReference,
    InvestigatorId, SourceTimestamp, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::correlation::{ConflictIndicator, CorrelationScore, CorrelationSignal};
use crate::entity::{validate_intel_id, EntityId};
use crate::error::{IntelError, IntelResult};

/// Strongly typed identifier for a directed intelligence relationship edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    ProfileAssociatedWithOrganization,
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
            Self::ProfileAssociatedWithOrganization => "PROFILE_ASSOCIATED_WITH_ORGANIZATION",
        }
    }
}

/// Human-in-the-loop review state for correlated intelligence relationships.
///
/// Relationships always originate as `SUGGESTED` and never auto-promote to `ACCEPTED`.
/// Once `REJECTED`, automated re-correlation must never resurrect the relationship to
/// `SUGGESTED` or `ACCEPTED`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum RelationshipReviewState {
    #[default]
    Suggested,
    Accepted,
    Rejected,
    NeedsReview,
}

impl RelationshipReviewState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Suggested => "SUGGESTED",
            Self::Accepted => "ACCEPTED",
            Self::Rejected => "REJECTED",
            Self::NeedsReview => "NEEDS_REVIEW",
        }
    }

    pub fn parse(raw: &str) -> IntelResult<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SUGGESTED" => Ok(Self::Suggested),
            "ACCEPTED" => Ok(Self::Accepted),
            "REJECTED" => Ok(Self::Rejected),
            "NEEDS_REVIEW" => Ok(Self::NeedsReview),
            _ => Err(IntelError::InvalidInput {
                entity: "RelationshipReviewState",
                field: "review_state",
                reason: "expected SUGGESTED, ACCEPTED, REJECTED, or NEEDS_REVIEW",
            }),
        }
    }
}

impl fmt::Display for RelationshipReviewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Recorded investigator review decision with attribution, timestamp, and reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigatorDecision {
    pub decision_id: String,
    pub case_id: CaseId,
    pub relationship_id: RelationshipId,
    pub previous_state: RelationshipReviewState,
    pub new_state: RelationshipReviewState,
    pub investigator_id: InvestigatorId,
    pub decided_at: Timestamp,
    pub reason: String,
}

impl InvestigatorDecision {
    pub fn try_new(
        decision_id: impl AsRef<str>,
        case_id: CaseId,
        relationship_id: RelationshipId,
        previous_state: RelationshipReviewState,
        new_state: RelationshipReviewState,
        investigator_id: InvestigatorId,
        decided_at: Timestamp,
        reason: impl AsRef<str>,
    ) -> IntelResult<Self> {
        let did = validate_intel_id(decision_id.as_ref(), "InvestigatorDecision")?;
        let cleaned_reason = reason.as_ref().trim();
        if cleaned_reason.is_empty() {
            return Err(IntelError::InvalidInput {
                entity: "InvestigatorDecision",
                field: "reason",
                reason: "investigator decision requires a non-empty reason",
            });
        }
        Ok(Self {
            decision_id: did,
            case_id,
            relationship_id,
            previous_state,
            new_state,
            investigator_id,
            decided_at,
            reason: cleaned_reason.to_owned(),
        })
    }
}

/// Persistent audit/history snapshot of a correlation run over a relationship edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationHistoryEntry {
    pub history_id: String,
    pub case_id: CaseId,
    pub relationship_id: RelationshipId,
    pub assessed_at: Timestamp,
    pub score: CorrelationScore,
    pub classification: CorrelationClassification,
    pub independent_evidence_count: usize,
    pub signals: Vec<CorrelationSignal>,
    pub conflicts: Vec<ConflictIndicator>,
    pub note: String,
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

fn default_rel_version() -> u64 {
    1
}

/// Evidence-backed directed relationship between two distinct entities within a single case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    score: CorrelationScore,
    #[serde(default)]
    signals: Vec<CorrelationSignal>,
    #[serde(default)]
    conflicts: Vec<ConflictIndicator>,
    #[serde(default)]
    review_state: RelationshipReviewState,
    #[serde(default)]
    source_platforms: Vec<String>,
    #[serde(default)]
    source_references: Vec<String>,
    #[serde(default)]
    collection_timestamp: Option<Timestamp>,
    #[serde(default = "default_rel_version")]
    version: u64,
    #[serde(default)]
    decisions: Vec<InvestigatorDecision>,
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
            score: CorrelationScore::default(),
            signals: Vec::new(),
            conflicts: Vec::new(),
            review_state: RelationshipReviewState::Suggested,
            source_platforms: Vec::new(),
            source_references: Vec::new(),
            collection_timestamp: None,
            version: 1,
            decisions: Vec::new(),
        })
    }

    /// Attaches heuristic correlation scoring, signals, and preserved conflicts.
    pub fn with_correlation_details(
        mut self,
        score: CorrelationScore,
        signals: Vec<CorrelationSignal>,
        conflicts: Vec<ConflictIndicator>,
    ) -> Self {
        self.score = score;
        self.signals = signals;
        self.conflicts = conflicts;
        self
    }

    /// Attaches source platforms, original source locators, and ANVIKSHA collection timestamp.
    pub fn with_source_provenance(
        mut self,
        source_platforms: Vec<String>,
        source_references: Vec<String>,
        collection_timestamp: Option<Timestamp>,
    ) -> Self {
        for plat in source_platforms {
            let norm = plat.trim().to_ascii_lowercase();
            if !norm.is_empty() && !self.source_platforms.contains(&norm) {
                self.source_platforms.push(norm);
            }
        }
        for loc in source_references {
            let clean = loc.trim().to_owned();
            if !clean.is_empty() && !self.source_references.contains(&clean) {
                self.source_references.push(clean);
            }
        }
        self.collection_timestamp = collection_timestamp;
        self
    }

    /// Restores persisted review state, optimistic version, and decision audit trail.
    pub fn with_persisted_review(
        mut self,
        review_state: RelationshipReviewState,
        version: u64,
        decisions: Vec<InvestigatorDecision>,
    ) -> Self {
        self.review_state = review_state;
        self.version = version.max(1);
        self.decisions = decisions;
        self
    }

    /// Applies an authorized human review decision and increments optimistic `version`.
    pub fn apply_decision(
        &mut self,
        decision_id: impl AsRef<str>,
        investigator_id: InvestigatorId,
        new_state: RelationshipReviewState,
        decided_at: Timestamp,
        reason: impl AsRef<str>,
    ) -> IntelResult<&InvestigatorDecision> {
        let decision = InvestigatorDecision::try_new(
            decision_id,
            self.case_id.clone(),
            self.id.clone(),
            self.review_state,
            new_state,
            investigator_id,
            decided_at,
            reason,
        )?;
        self.review_state = new_state;
        self.version = self.version.saturating_add(1);
        self.decisions.push(decision);
        self.decisions
            .last()
            .ok_or(IntelError::ReviewStateConflict {
                relationship_id: self.id.as_str().to_owned(),
                reason: "decision history append invariant failed",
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

    pub const fn score(&self) -> CorrelationScore {
        self.score
    }

    pub fn signals(&self) -> &[CorrelationSignal] {
        &self.signals
    }

    pub fn conflicts(&self) -> &[ConflictIndicator] {
        &self.conflicts
    }

    pub const fn review_state(&self) -> RelationshipReviewState {
        self.review_state
    }

    pub fn source_platforms(&self) -> &[String] {
        &self.source_platforms
    }

    pub fn source_references(&self) -> &[String] {
        &self.source_references
    }

    pub fn collection_timestamp(&self) -> Option<Timestamp> {
        self.collection_timestamp
    }

    pub const fn version(&self) -> u64 {
        self.version
    }

    pub fn decisions(&self) -> &[InvestigatorDecision] {
        &self.decisions
    }
}

/// Computes a deterministic, order-normalized or directed `RelationshipId` so repeated
/// correlations produce stable edge identities across collection runs.
pub fn canonical_relationship_id(
    rel_type: RelationshipType,
    source: &EntityId,
    target: &EntityId,
) -> IntelResult<RelationshipId> {
    let raw = format!(
        "{}|{}|{}",
        rel_type.as_str(),
        source.as_str(),
        target.as_str()
    );
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in raw.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let tag = match rel_type {
        RelationshipType::UsernameObservedOnProfile => "usrprof",
        RelationshipType::ProfileLinkedToDomain => "profdom",
        RelationshipType::ProfilePublishedContent => "profpub",
        RelationshipType::EmailObservedInEvidence => "emailev",
        RelationshipType::PhoneObservedInEvidence => "phoneev",
        RelationshipType::DomainResolvesToIp => "domip",
        RelationshipType::ProfilesShareObservedAttribute => "profshare",
        RelationshipType::EntitySupportedByEvidence => "entev",
        RelationshipType::OrganizationAssociatedWithDomain => "orgdom",
        RelationshipType::ProfileAssociatedWithOrganization => "proforg",
    };
    RelationshipId::new(format!("rel-{tag}-{hash:016x}"))
}

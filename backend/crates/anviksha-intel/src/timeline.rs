//! Unified, evidence-backed cross-platform timeline separating source activity,
//! collection captures, and investigator analytical/review actions.

use std::collections::BTreeSet;

use anviksha_core::{
    CaseId, DataOrigin, EvidenceClassification, EvidenceReference, HistoricalIntegrityState,
    SourceTimestamp, Timestamp, TimestampUnavailableReason,
};
use serde::{Deserialize, Serialize};

use crate::entity::EntityId;
use crate::error::{IntelError, IntelResult};
use crate::relationship::{InvestigatorDecision, RelationshipId};

/// Broad epistemic origin separating external source events from ANVIKSHA actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TimelineEventOriginCategory {
    SourceActivity,
    CollectionCapture,
    InvestigatorReview,
}

impl TimelineEventOriginCategory {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SourceActivity => "SOURCE_ACTIVITY",
            Self::CollectionCapture => "COLLECTION_CAPTURE",
            Self::InvestigatorReview => "INVESTIGATOR_REVIEW",
        }
    }
}

/// Specific event classification in a unified case investigation timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TimelineEventKind {
    PublicPost,
    PublicComment,
    ProfileObservation,
    ContentEditConfirmed,
    HistoricalSnapshot,
    CollectionEvent,
    CorrelationEvent,
    ReviewDecisionEvent,
    ConfirmedDeletion,
    ContentNoLongerVisible,
}

impl TimelineEventKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PublicPost => "PUBLIC_POST",
            Self::PublicComment => "PUBLIC_COMMENT",
            Self::ProfileObservation => "PROFILE_OBSERVATION",
            Self::ContentEditConfirmed => "CONTENT_EDIT_CONFIRMED",
            Self::HistoricalSnapshot => "HISTORICAL_SNAPSHOT",
            Self::CollectionEvent => "COLLECTION_EVENT",
            Self::CorrelationEvent => "CORRELATION_EVENT",
            Self::ReviewDecisionEvent => "REVIEW_DECISION_EVENT",
            Self::ConfirmedDeletion => "CONFIRMED_DELETION",
            Self::ContentNoLongerVisible => "CONTENT_NO_LONGER_VISIBLE",
        }
    }

    pub const fn default_origin_category(&self) -> TimelineEventOriginCategory {
        match self {
            Self::PublicPost
            | Self::PublicComment
            | Self::ProfileObservation
            | Self::ContentEditConfirmed
            | Self::ConfirmedDeletion
            | Self::ContentNoLongerVisible => TimelineEventOriginCategory::SourceActivity,
            Self::HistoricalSnapshot | Self::CollectionEvent => {
                TimelineEventOriginCategory::CollectionCapture
            }
            Self::CorrelationEvent | Self::ReviewDecisionEvent => {
                TimelineEventOriginCategory::InvestigatorReview
            }
        }
    }
}

/// Canonical timeline record preserving original vs. collection timestamps and evidence refs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedTimelineEvent {
    pub event_id: String,
    pub case_id: CaseId,
    pub kind: TimelineEventKind,
    pub origin_category: TimelineEventOriginCategory,
    pub platform: String,
    pub actor_ref: Option<String>,
    pub source_url: Option<String>,
    pub source_timestamp: SourceTimestamp,
    pub collected_at: Timestamp,
    pub confirmed_deletion: bool,
    pub historical_state: Option<String>,
    pub data_origin: DataOrigin,
    pub evidence_refs: Vec<EvidenceReference>,
    pub related_entity_ids: Vec<EntityId>,
    pub related_relationship_id: Option<RelationshipId>,
    pub summary: String,
}

fn extract_utc_timestamp(ts: &SourceTimestamp) -> Option<Timestamp> {
    match ts {
        SourceTimestamp::Available { timestamp, .. } => Some(*timestamp),
        SourceTimestamp::Unavailable { .. } => None,
    }
}

impl UnifiedTimelineEvent {
    pub fn validate(&self) -> IntelResult<()> {
        if self.event_id.trim().is_empty() {
            return Err(IntelError::InvalidInput {
                entity: "UnifiedTimelineEvent",
                field: "event_id",
                reason: "event_id cannot be empty",
            });
        }
        if self.platform.trim().is_empty() {
            return Err(IntelError::InvalidInput {
                entity: "UnifiedTimelineEvent",
                field: "platform",
                reason: "platform cannot be empty",
            });
        }
        if self.confirmed_deletion && self.kind != TimelineEventKind::ConfirmedDeletion {
            return Err(IntelError::InvalidInput {
                entity: "UnifiedTimelineEvent",
                field: "confirmed_deletion",
                reason: "confirmed_deletion may only be true for ConfirmedDeletion events",
            });
        }
        if self.kind == TimelineEventKind::ContentNoLongerVisible && self.confirmed_deletion {
            return Err(IntelError::InvalidInput {
                entity: "UnifiedTimelineEvent",
                field: "confirmed_deletion",
                reason: "no-longer-visible content must never be marked as confirmed deleted",
            });
        }
        Ok(())
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.data_origin.classification()
    }

    pub fn from_decision(
        decision: &InvestigatorDecision,
        platform_hint: Option<&str>,
        data_origin: DataOrigin,
    ) -> Self {
        Self {
            event_id: format!("tl-dec-{}", decision.decision_id),
            case_id: decision.case_id.clone(),
            kind: TimelineEventKind::ReviewDecisionEvent,
            origin_category: TimelineEventOriginCategory::InvestigatorReview,
            platform: platform_hint.unwrap_or("anviksha-intel").to_owned(),
            actor_ref: Some(decision.investigator_id.as_str().to_owned()),
            source_url: None,
            source_timestamp: SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            ),
            collected_at: decision.decided_at,
            confirmed_deletion: false,
            historical_state: None,
            data_origin,
            evidence_refs: Vec::new(),
            related_entity_ids: Vec::new(),
            related_relationship_id: Some(decision.relationship_id.clone()),
            summary: format!(
                "Investigator transitioned relationship `{}` from {} to {} ({})",
                decision.relationship_id,
                decision.previous_state.as_str(),
                decision.new_state.as_str(),
                decision.reason
            ),
        }
    }
}

/// Sorted, deduplicated unified case timeline with epistemic and completeness counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedTimeline {
    pub case_id: CaseId,
    pub events: Vec<UnifiedTimelineEvent>,
    pub source_event_count: usize,
    pub collection_event_count: usize,
    pub investigator_action_count: usize,
    pub unavailable_timestamp_count: usize,
    pub confirmed_deletion_count: usize,
    pub no_longer_visible_count: usize,
}

/// Deterministic unified timeline builder enforcing case boundaries and epistemic distinctions.
pub struct UnifiedTimelineBuilder;

impl UnifiedTimelineBuilder {
    pub fn build(
        case_id: &CaseId,
        raw_events: Vec<UnifiedTimelineEvent>,
    ) -> IntelResult<UnifiedTimeline> {
        let mut seen_ids = BTreeSet::new();
        let mut events = Vec::with_capacity(raw_events.len());

        for ev in raw_events {
            if &ev.case_id != case_id {
                return Err(IntelError::CrossCaseBoundaryViolation {
                    expected_case: case_id.as_str().to_owned(),
                    actual_case: ev.case_id.as_str().to_owned(),
                });
            }
            ev.validate()?;
            if seen_ids.insert(ev.event_id.clone()) {
                events.push(ev);
            }
        }

        events.sort_by(|a, b| {
            let eff_a = extract_utc_timestamp(&a.source_timestamp).unwrap_or(a.collected_at);
            let eff_b = extract_utc_timestamp(&b.source_timestamp).unwrap_or(b.collected_at);
            eff_a
                .cmp(&eff_b)
                .then_with(|| a.collected_at.cmp(&b.collected_at))
                .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
                .then_with(|| a.event_id.cmp(&b.event_id))
        });

        let source_event_count = events
            .iter()
            .filter(|e| e.origin_category == TimelineEventOriginCategory::SourceActivity)
            .count();
        let collection_event_count = events
            .iter()
            .filter(|e| e.origin_category == TimelineEventOriginCategory::CollectionCapture)
            .count();
        let investigator_action_count = events
            .iter()
            .filter(|e| e.origin_category == TimelineEventOriginCategory::InvestigatorReview)
            .count();
        let unavailable_timestamp_count = events
            .iter()
            .filter(|e| extract_utc_timestamp(&e.source_timestamp).is_none())
            .count();
        let confirmed_deletion_count = events.iter().filter(|e| e.confirmed_deletion).count();
        let no_longer_visible_count = events
            .iter()
            .filter(|e| e.kind == TimelineEventKind::ContentNoLongerVisible)
            .count();

        Ok(UnifiedTimeline {
            case_id: case_id.clone(),
            events,
            source_event_count,
            collection_event_count,
            investigator_action_count,
            unavailable_timestamp_count,
            confirmed_deletion_count,
            no_longer_visible_count,
        })
    }
}

/// Maps `HistoricalIntegrityState` to deterministic non-fabricated labels and timeline kind.
pub fn classify_historical_state(
    state: &HistoricalIntegrityState,
) -> (TimelineEventKind, bool, &'static str) {
    match state {
        HistoricalIntegrityState::ConfirmedDeleted { .. } => (
            TimelineEventKind::ConfirmedDeletion,
            true,
            "CONFIRMED_DELETED",
        ),
        HistoricalIntegrityState::NoLongerVisible { .. } => (
            TimelineEventKind::ContentNoLongerVisible,
            false,
            "NO_LONGER_VISIBLE",
        ),
        HistoricalIntegrityState::FirstDetectedMissing { .. } => (
            TimelineEventKind::ContentNoLongerVisible,
            false,
            "FIRST_DETECTED_MISSING",
        ),
        HistoricalIntegrityState::EditedWithConfirmedRevisions { .. } => (
            TimelineEventKind::ContentEditConfirmed,
            false,
            "EDITED_WITH_CONFIRMED_REVISIONS",
        ),
        HistoricalIntegrityState::PreviouslyObserved { .. } => (
            TimelineEventKind::HistoricalSnapshot,
            false,
            "PREVIOUSLY_OBSERVED",
        ),
        HistoricalIntegrityState::LastSuccessfullyObserved { .. } => (
            TimelineEventKind::HistoricalSnapshot,
            false,
            "LAST_SUCCESSFULLY_OBSERVED",
        ),
        HistoricalIntegrityState::ImportedHistoricalEvidence { .. } => (
            TimelineEventKind::HistoricalSnapshot,
            false,
            "IMPORTED_HISTORICAL_EVIDENCE",
        ),
    }
}

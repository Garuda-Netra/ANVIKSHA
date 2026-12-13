//! Persistent intelligence correlation, investigator review workflow, cross-platform
//! queries, and unified timeline orchestration inside `InvestigationEngine`.

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_INTEL_SEQ: AtomicU64 = AtomicU64::new(1);

use anviksha_core::{
    AttributeValue, CaseId, CollectionSnapshot, ConfidenceAssessment, ConfidenceLevel, DataOrigin,
    EvidenceId, EvidenceReference, Finding, FindingAttribute, FindingPayload, FindingSpec,
    HistoricalActivity, InvestigatorId, SourceTimestamp, Timestamp, TimestampUnavailableReason,
};
use anviksha_evidence::{CustodyEventId, CustodyLedger, EvidenceError};
use anviksha_intel::{
    independent_evidence_count, ConflictIndicator, CorrelationClassification, CorrelationEngine,
    CorrelationHistoryEntry, CorrelationScore, CorrelationSignal, CrossPlatformExtractor, EntityId,
    EntitySpec, EntityType, EntityValue, IntelEntity, IntelRelationship, InvestigatorDecision,
    RelationshipId, RelationshipReviewState, RelationshipSpec, RelationshipType, TimelineEventKind,
    TimelineEventOriginCategory, UnifiedTimeline, UnifiedTimelineBuilder, UnifiedTimelineEvent,
};
use anviksha_security::{
    AccessContext, AuditAction, AuditDecision, AuditEvent, AuditEventId, AuditEventSpec,
    AuditMetadata, AuditResourceType, AuthorizationRequest, Permission, PolicyEngine,
};
use anviksha_storage::{
    AuditRepository, EvidenceMetadataRepository, FindingRepository, IntelGraphRepository,
    IntelRelationshipFilter, PersistedCorrelationHistoryRecord, PersistedEntityRecord,
    PersistedRelationshipDecisionRecord, PersistedRelationshipRecord, StorageError,
};
use serde_json::Value;

use crate::engine::InvestigationEngine;
use crate::error::{EngineError, EngineResult};

const MAX_VAULT_JSON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CASE_FINDINGS_READ: usize = 500;

/// Summary emitted after running cross-platform intelligence correlation on a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationRunSummary {
    pub case_id: CaseId,
    pub entities_persisted: usize,
    pub relationships_persisted: usize,
    pub rejected_preserved_count: usize,
    pub conflict_count: usize,
    pub history_entries_recorded: usize,
    pub timeline_event_count: usize,
    pub assessed_at: Timestamp,
}

/// Complete case-scoped view of a single persisted entity, adjacent edges, and timeline events.
#[derive(Debug, Clone)]
pub struct EntityDetail {
    pub entity: IntelEntity,
    pub relationships: Vec<IntelRelationship>,
    pub timeline_events: Vec<UnifiedTimelineEvent>,
}

/// Complete view of a single relationship edge, endpoints, review decisions, and correlation history.
#[derive(Debug, Clone)]
pub struct RelationshipDetail {
    pub relationship: IntelRelationship,
    pub source_entity: IntelEntity,
    pub target_entity: IntelEntity,
    pub decisions: Vec<InvestigatorDecision>,
    pub history: Vec<CorrelationHistoryEntry>,
}

/// Supported cross-platform investigation query patterns inside a single authorized case.
#[derive(Debug, Clone)]
pub enum CrossPlatformQueryKind {
    ProfilesByUsername {
        username: String,
    },
    RelationshipEvidence {
        relationship_id: RelationshipId,
    },
    ContentByEntity {
        entity_id: EntityId,
    },
    ActivityTimeline {
        entity_id: Option<EntityId>,
        platform: Option<String>,
        limit: usize,
    },
    ConflictingEvidence,
    MultiSourceEntities {
        min_sources: usize,
    },
}

/// Typed, redacted cross-platform intelligence query response.
#[derive(Debug, Clone)]
pub struct CrossPlatformQueryResult {
    pub case_id: CaseId,
    pub query_label: &'static str,
    pub entities: Vec<IntelEntity>,
    pub relationships: Vec<IntelRelationship>,
    pub timeline_events: Vec<UnifiedTimelineEvent>,
    pub summary_notes: Vec<String>,
}

impl InvestigationEngine {
    /// Correlates persisted case findings and verified vault snapshots into the persistent
    /// intelligence graph, preserving any previously `REJECTED` edges and recording audit events.
    pub async fn correlate_case_intelligence(
        &self,
        access_ctx: Option<&AccessContext>,
        ledger: &mut CustodyLedger,
        case_id: &CaseId,
        assessed_at: Timestamp,
    ) -> EngineResult<CorrelationRunSummary> {
        enforce_case_permission(
            self.policy(),
            access_ctx,
            Permission::FindingManage,
            case_id,
        )?;
        enforce_case_permission(self.policy(), access_ctx, Permission::EvidenceView, case_id)?;
        let actor = require_actor(access_ctx)?;

        let (findings, snapshots) = self
            .load_verified_case_inputs(
                actor.actor().id(),
                actor.origin(),
                ledger,
                case_id,
                assessed_at,
            )
            .await?;

        let extracted = CrossPlatformExtractor::extract(case_id, &findings, &snapshots)
            .map_err(EngineError::IntelFailed)?;

        let corr_engine = CorrelationEngine::new();
        let assessments = corr_engine
            .correlate_case(
                access_ctx,
                self.policy(),
                case_id,
                &extracted.entities,
                assessed_at,
            )
            .map_err(EngineError::IntelFailed)?;

        let mut all_relationships = extracted.structural_relationships;
        for assessment in &assessments {
            if let Some(ref rel) = assessment.suggested_relationship {
                if !all_relationships.iter().any(|r| r.id() == rel.id()) {
                    all_relationships.push(rel.clone());
                }
            }
        }

        let mut tx = self
            .pool()
            .begin_tx()
            .await
            .map_err(EngineError::StorageFailed)?;

        for entity in &extracted.entities {
            let rec = entity_to_persisted(entity, assessed_at)?;
            IntelGraphRepository::upsert_entity(&mut tx, &rec)
                .await
                .map_err(EngineError::StorageFailed)?;
        }

        let mut rejected_preserved_count = 0usize;
        let mut conflict_count = 0usize;
        let mut history_entries_recorded = 0usize;
        let mut persisted_rels = Vec::with_capacity(all_relationships.len());

        for (idx, rel) in all_relationships.iter().enumerate() {
            let rec = relationship_to_persisted(rel, assessed_at)?;
            let saved = IntelGraphRepository::upsert_relationship(&mut tx, &rec)
                .await
                .map_err(EngineError::StorageFailed)?;
            if saved.review_state == "REJECTED" {
                rejected_preserved_count += 1;
            }
            if saved.has_conflicts {
                conflict_count += 1;
            }

            let ind_count =
                i64::try_from(independent_evidence_count(rel.evidence_refs())).unwrap_or(i64::MAX);
            let hist_seq = NEXT_INTEL_SEQ.fetch_add(1, Ordering::Relaxed);
            let hist = PersistedCorrelationHistoryRecord {
                history_id: format!(
                    "hist-{}-{idx}-{}-{hist_seq}",
                    assessed_at.unix_secs(),
                    saved.version
                ),
                case_id: case_id.clone(),
                relationship_id: saved.relationship_id.clone(),
                assessed_at,
                score: saved.score,
                classification: saved.classification.clone(),
                independent_evidence_count: ind_count,
                signals_json: saved.signals_json.clone(),
                conflicts_json: saved.conflicts_json.clone(),
                note: if saved.review_state == "REJECTED" {
                    "Re-correlation observed updated evidence; preserved prior REJECTED review state"
                        .to_owned()
                } else {
                    "Correlation assessment persisted".to_owned()
                },
            };
            IntelGraphRepository::record_correlation_history(&mut tx, &hist)
                .await
                .map_err(EngineError::StorageFailed)?;
            history_entries_recorded += 1;
            persisted_rels.push(saved);
        }

        let aud_seq = NEXT_INTEL_SEQ.fetch_add(1, Ordering::Relaxed);
        let event_id = format!(
            "aud-corr-{}-{}-{aud_seq}",
            bounded_id_part(case_id.as_str(), 40),
            assessed_at.unix_secs()
        );
        let audit_evt = build_intel_audit_event(
            &event_id,
            actor,
            AuditAction::FindingModified,
            AuditResourceType::Finding,
            case_id.as_str(),
            case_id,
            assessed_at,
            "Executed cross-platform case intelligence correlation",
            &[
                ("entities_persisted", &extracted.entities.len().to_string()),
                ("relationships_persisted", &persisted_rels.len().to_string()),
            ],
        )?;
        AuditRepository::append(&mut tx, &audit_evt)
            .await
            .map_err(EngineError::StorageFailed)?;

        tx.commit().await.map_err(EngineError::StorageFailed)?;

        Ok(CorrelationRunSummary {
            case_id: case_id.clone(),
            entities_persisted: extracted.entities.len(),
            relationships_persisted: persisted_rels.len(),
            rejected_preserved_count,
            conflict_count,
            history_entries_recorded,
            timeline_event_count: extracted.timeline_events.len(),
            assessed_at,
        })
    }

    /// Applies an authorized investigator review decision (`SUGGESTED`, `ACCEPTED`, `REJECTED`,
    /// `NEEDS_REVIEW`) with optimistic concurrency version checking and audit logging.
    #[allow(clippy::too_many_arguments)]
    pub async fn review_relationship(
        &self,
        access_ctx: Option<&AccessContext>,
        case_id: &CaseId,
        relationship_id: &RelationshipId,
        new_state: RelationshipReviewState,
        expected_version: u64,
        reason: &str,
        decided_at: Timestamp,
    ) -> EngineResult<IntelRelationship> {
        enforce_case_permission(
            self.policy(),
            access_ctx,
            Permission::FindingManage,
            case_id,
        )?;
        let actor = require_actor(access_ctx)?;

        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(EngineError::InvalidRequest {
                field: "reason",
                reason: "relationship review decision requires a non-empty reason",
            });
        }
        let expected_i64 =
            i64::try_from(expected_version).map_err(|_| EngineError::InvalidRequest {
                field: "expected_version",
                reason: "expected_version is out of valid range",
            })?;
        if expected_i64 < 1 {
            return Err(EngineError::InvalidRequest {
                field: "expected_version",
                reason: "expected_version must be >= 1",
            });
        }

        let dec_seq = NEXT_INTEL_SEQ.fetch_add(1, Ordering::Relaxed);
        let decision_id = format!(
            "dec-{}-v{}-{}-{dec_seq}",
            bounded_id_part(relationship_id.as_str(), 40),
            expected_version,
            decided_at.unix_secs()
        );

        let mut tx = self
            .pool()
            .begin_tx()
            .await
            .map_err(EngineError::StorageFailed)?;

        let current =
            IntelGraphRepository::get_relationship(&mut tx, case_id, relationship_id.as_str())
                .await
                .map_err(map_intel_storage_err)?;

        let decision_rec = PersistedRelationshipDecisionRecord {
            decision_id: decision_id.clone(),
            case_id: case_id.clone(),
            relationship_id: relationship_id.as_str().to_owned(),
            previous_state: current.review_state,
            new_state: new_state.as_str().to_owned(),
            investigator_id: actor.actor().id().clone(),
            decided_at,
            reason: clean_reason.to_owned(),
        };

        let updated =
            IntelGraphRepository::apply_review_decision(&mut tx, &decision_rec, expected_i64)
                .await
                .map_err(map_intel_storage_err)?;
        let decisions = IntelGraphRepository::list_decisions_for_relationship(
            &mut tx,
            case_id,
            relationship_id.as_str(),
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        let audit_evt = build_intel_audit_event(
            &format!("aud-{decision_id}"),
            actor,
            AuditAction::FindingModified,
            AuditResourceType::Finding,
            relationship_id.as_str(),
            case_id,
            decided_at,
            clean_reason,
            &[
                ("review_state", new_state.as_str()),
                ("version", &updated.version.to_string()),
            ],
        )?;
        AuditRepository::append(&mut tx, &audit_evt)
            .await
            .map_err(EngineError::StorageFailed)?;

        tx.commit().await.map_err(EngineError::StorageFailed)?;
        persisted_to_relationship(&self.pool(), &updated, &decisions).await
    }

    /// Lists persisted entities inside an authorized case with bounded pagination.
    pub async fn list_case_entities(
        &self,
        access_ctx: Option<&AccessContext>,
        case_id: &CaseId,
        entity_type: Option<EntityType>,
        limit: usize,
        offset: usize,
    ) -> EngineResult<Vec<IntelEntity>> {
        enforce_case_permission(self.policy(), access_ctx, Permission::FindingView, case_id)?;
        let rows = IntelGraphRepository::list_entities(
            self.pool(),
            case_id,
            entity_type.map(|t| t.as_str()),
            i64::try_from(limit).unwrap_or(50),
            i64::try_from(offset).unwrap_or(0),
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(persisted_to_entity(self.pool(), row).await?);
        }
        Ok(out)
    }

    /// Fetches full entity details, connected relationships, and related timeline events.
    pub async fn get_case_entity_detail(
        &self,
        access_ctx: Option<&AccessContext>,
        ledger: &mut CustodyLedger,
        case_id: &CaseId,
        entity_id: &EntityId,
    ) -> EngineResult<EntityDetail> {
        enforce_case_permission(self.policy(), access_ctx, Permission::FindingView, case_id)?;
        enforce_case_permission(self.policy(), access_ctx, Permission::EvidenceView, case_id)?;

        let row = IntelGraphRepository::get_entity(self.pool(), case_id, entity_id.as_str())
            .await
            .map_err(map_intel_storage_err)?;
        let entity = persisted_to_entity(self.pool(), &row).await?;

        let rel_rows = IntelGraphRepository::list_relationships(
            self.pool(),
            case_id,
            &IntelRelationshipFilter {
                entity_id: Some(entity_id.as_str().to_owned()),
                limit: 100,
                offset: 0,
                ..Default::default()
            },
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        let mut relationships = Vec::with_capacity(rel_rows.len());
        for rel_row in &rel_rows {
            let decs = IntelGraphRepository::list_decisions_for_relationship(
                self.pool(),
                case_id,
                &rel_row.relationship_id,
            )
            .await
            .map_err(EngineError::StorageFailed)?;
            relationships.push(persisted_to_relationship(self.pool(), rel_row, &decs).await?);
        }

        let timeline = self
            .build_unified_case_timeline(access_ctx, ledger, case_id)
            .await?;
        let timeline_events = timeline
            .events
            .into_iter()
            .filter(|ev| ev.related_entity_ids.iter().any(|id| id == entity_id))
            .collect();

        Ok(EntityDetail {
            entity,
            relationships,
            timeline_events,
        })
    }

    /// Lists case relationships filtered by review state, classification, or unresolved conflicts.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_case_relationships(
        &self,
        access_ctx: Option<&AccessContext>,
        case_id: &CaseId,
        review_state: Option<RelationshipReviewState>,
        classification: Option<CorrelationClassification>,
        has_conflicts_only: bool,
        limit: usize,
        offset: usize,
    ) -> EngineResult<Vec<IntelRelationship>> {
        enforce_case_permission(self.policy(), access_ctx, Permission::FindingView, case_id)?;

        let rows = IntelGraphRepository::list_relationships(
            self.pool(),
            case_id,
            &IntelRelationshipFilter {
                review_state: review_state.map(|s| s.as_str().to_owned()),
                classification: classification.map(|c| c.as_str().to_owned()),
                has_conflicts_only,
                entity_id: None,
                limit: i64::try_from(limit).unwrap_or(50),
                offset: i64::try_from(offset).unwrap_or(0),
            },
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let decs = IntelGraphRepository::list_decisions_for_relationship(
                self.pool(),
                case_id,
                &row.relationship_id,
            )
            .await
            .map_err(EngineError::StorageFailed)?;
            out.push(persisted_to_relationship(self.pool(), row, &decs).await?);
        }
        Ok(out)
    }

    /// Fetches a single relationship edge together with endpoints, review history, and correlation history.
    pub async fn get_case_relationship_detail(
        &self,
        access_ctx: Option<&AccessContext>,
        case_id: &CaseId,
        relationship_id: &RelationshipId,
    ) -> EngineResult<RelationshipDetail> {
        enforce_case_permission(self.policy(), access_ctx, Permission::FindingView, case_id)?;

        let row =
            IntelGraphRepository::get_relationship(self.pool(), case_id, relationship_id.as_str())
                .await
                .map_err(map_intel_storage_err)?;
        let dec_rows = IntelGraphRepository::list_decisions_for_relationship(
            self.pool(),
            case_id,
            relationship_id.as_str(),
        )
        .await
        .map_err(EngineError::StorageFailed)?;
        let hist_rows = IntelGraphRepository::list_correlation_history(
            self.pool(),
            case_id,
            relationship_id.as_str(),
            50,
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        let src_row = IntelGraphRepository::get_entity(self.pool(), case_id, &row.source_entity_id)
            .await
            .map_err(map_intel_storage_err)?;
        let dst_row = IntelGraphRepository::get_entity(self.pool(), case_id, &row.target_entity_id)
            .await
            .map_err(map_intel_storage_err)?;

        let relationship = persisted_to_relationship(self.pool(), &row, &dec_rows).await?;
        let source_entity = persisted_to_entity(self.pool(), &src_row).await?;
        let target_entity = persisted_to_entity(self.pool(), &dst_row).await?;
        let decisions = dec_rows
            .iter()
            .map(persisted_to_decision)
            .collect::<EngineResult<Vec<_>>>()?;
        let history = hist_rows
            .iter()
            .map(persisted_to_history)
            .collect::<EngineResult<Vec<_>>>()?;

        Ok(RelationshipDetail {
            relationship,
            source_entity,
            target_entity,
            decisions,
            history,
        })
    }

    /// Builds a unified chronological timeline across findings, vault snapshots, correlation edges,
    /// and investigator review decisions without overwriting unavailable source timestamps.
    pub async fn build_unified_case_timeline(
        &self,
        access_ctx: Option<&AccessContext>,
        ledger: &mut CustodyLedger,
        case_id: &CaseId,
    ) -> EngineResult<UnifiedTimeline> {
        enforce_case_permission(self.policy(), access_ctx, Permission::FindingView, case_id)?;
        enforce_case_permission(self.policy(), access_ctx, Permission::EvidenceView, case_id)?;
        let actor = require_actor(access_ctx)?;
        let now = Timestamp::now_utc().map_err(EngineError::DomainViolation)?;

        let (findings, snapshots) = self
            .load_verified_case_inputs(actor.actor().id(), actor.origin(), ledger, case_id, now)
            .await?;

        let extracted = CrossPlatformExtractor::extract(case_id, &findings, &snapshots)
            .map_err(EngineError::IntelFailed)?;
        let mut events = extracted.timeline_events;

        let rel_rows = IntelGraphRepository::list_relationships(
            self.pool(),
            case_id,
            &IntelRelationshipFilter {
                limit: 100,
                offset: 0,
                ..Default::default()
            },
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        for row in &rel_rows {
            let dec_rows = IntelGraphRepository::list_decisions_for_relationship(
                self.pool(),
                case_id,
                &row.relationship_id,
            )
            .await
            .map_err(EngineError::StorageFailed)?;
            let rel = persisted_to_relationship(self.pool(), row, &dec_rows).await?;

            if let Some(col_ts) = rel.collection_timestamp() {
                let primary_origin = rel
                    .data_origins()
                    .first()
                    .copied()
                    .unwrap_or(DataOrigin::PublicWeb);
                events.push(UnifiedTimelineEvent {
                    event_id: format!("tl-corr-{}", rel.id().as_str()),
                    case_id: case_id.clone(),
                    kind: TimelineEventKind::CorrelationEvent,
                    origin_category: TimelineEventOriginCategory::InvestigatorReview,
                    platform: if rel.source_platforms().is_empty() {
                        "anviksha-intel".to_owned()
                    } else {
                        rel.source_platforms().join(",")
                    },
                    actor_ref: None,
                    source_url: rel.source_references().first().cloned(),
                    source_timestamp: rel.observed_at().clone(),
                    collected_at: col_ts,
                    confirmed_deletion: false,
                    historical_state: None,
                    data_origin: primary_origin,
                    evidence_refs: rel.evidence_refs().to_vec(),
                    related_entity_ids: vec![
                        rel.source_entity_id().clone(),
                        rel.target_entity_id().clone(),
                    ],
                    related_relationship_id: Some(rel.id().clone()),
                    summary: format!(
                        "Correlated {} ({}, state={}, score={}/100)",
                        rel.relationship_type().as_str(),
                        rel.classification().as_str(),
                        rel.review_state().as_str(),
                        rel.score().value()
                    ),
                });
            }

            let primary_origin = rel
                .data_origins()
                .first()
                .copied()
                .unwrap_or(DataOrigin::PublicWeb);
            let plat_hint = rel.source_platforms().first().map(String::as_str);
            for dec in rel.decisions() {
                let mut dec_ev =
                    UnifiedTimelineEvent::from_decision(dec, plat_hint, primary_origin);
                dec_ev.related_entity_ids = vec![
                    rel.source_entity_id().clone(),
                    rel.target_entity_id().clone(),
                ];
                events.push(dec_ev);
            }
        }

        UnifiedTimelineBuilder::build(case_id, events).map_err(EngineError::IntelFailed)
    }

    /// Executes structured cross-platform investigation queries within a single authorized case.
    pub async fn query_cross_platform(
        &self,
        access_ctx: Option<&AccessContext>,
        ledger: &mut CustodyLedger,
        case_id: &CaseId,
        query: CrossPlatformQueryKind,
    ) -> EngineResult<CrossPlatformQueryResult> {
        enforce_case_permission(self.policy(), access_ctx, Permission::FindingView, case_id)?;

        match query {
            CrossPlatformQueryKind::ProfilesByUsername { username } => {
                let needle = username.trim().trim_start_matches('@').to_ascii_lowercase();
                if needle.is_empty() {
                    return Err(EngineError::InvalidRequest {
                        field: "username",
                        reason: "username filter cannot be empty",
                    });
                }
                let entities = self
                    .list_case_entities(access_ctx, case_id, None, 100, 0)
                    .await?;
                let matched_entities: Vec<IntelEntity> = entities
                    .into_iter()
                    .filter(|e| match e.value() {
                        EntityValue::SocialProfile { username: u, .. } => u
                            .trim()
                            .trim_start_matches('@')
                            .eq_ignore_ascii_case(&needle),
                        EntityValue::Username { handle } => handle
                            .trim()
                            .trim_start_matches('@')
                            .eq_ignore_ascii_case(&needle),
                        _ => false,
                    })
                    .collect();

                let mut rels = Vec::new();
                for ent in &matched_entities {
                    let adjacent = IntelGraphRepository::list_relationships(
                        self.pool(),
                        case_id,
                        &IntelRelationshipFilter {
                            entity_id: Some(ent.id().as_str().to_owned()),
                            limit: 50,
                            offset: 0,
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(EngineError::StorageFailed)?;
                    for r in &adjacent {
                        if !rels.iter().any(|existing: &IntelRelationship| {
                            existing.id().as_str() == r.relationship_id
                        }) {
                            let decs = IntelGraphRepository::list_decisions_for_relationship(
                                self.pool(),
                                case_id,
                                &r.relationship_id,
                            )
                            .await
                            .map_err(EngineError::StorageFailed)?;
                            rels.push(persisted_to_relationship(self.pool(), r, &decs).await?);
                        }
                    }
                }

                Ok(CrossPlatformQueryResult {
                    case_id: case_id.clone(),
                    query_label: "PROFILES_BY_USERNAME",
                    summary_notes: vec![format!(
                        "Matched {} profile/username entity record(s); identical usernames alone never prove common personhood",
                        matched_entities.len()
                    )],
                    entities: matched_entities,
                    relationships: rels,
                    timeline_events: Vec::new(),
                })
            }
            CrossPlatformQueryKind::RelationshipEvidence { relationship_id } => {
                let detail = self
                    .get_case_relationship_detail(access_ctx, case_id, &relationship_id)
                    .await?;
                let ev_count = detail.relationship.evidence_refs().len();
                Ok(CrossPlatformQueryResult {
                    case_id: case_id.clone(),
                    query_label: "RELATIONSHIP_EVIDENCE",
                    entities: vec![detail.source_entity, detail.target_entity],
                    relationships: vec![detail.relationship],
                    timeline_events: Vec::new(),
                    summary_notes: vec![format!(
                        "Relationship backed by {ev_count} evidence artifact(s) and {} human review decision(s)",
                        detail.decisions.len()
                    )],
                })
            }
            CrossPlatformQueryKind::ContentByEntity { entity_id } => {
                let detail = self
                    .get_case_entity_detail(access_ctx, ledger, case_id, &entity_id)
                    .await?;
                let mut entities = vec![detail.entity];
                let mut content_rels = Vec::new();
                for rel in detail.relationships {
                    if matches!(
                        rel.relationship_type(),
                        RelationshipType::ProfilePublishedContent
                    ) {
                        let target_id = if rel.source_entity_id() == &entity_id {
                            rel.target_entity_id()
                        } else {
                            rel.source_entity_id()
                        };
                        if let Ok(target_row) = IntelGraphRepository::get_entity(
                            self.pool(),
                            case_id,
                            target_id.as_str(),
                        )
                        .await
                        {
                            if let Ok(ent) = persisted_to_entity(self.pool(), &target_row).await {
                                if !entities.iter().any(|e| e.id() == ent.id()) {
                                    entities.push(ent);
                                }
                            }
                        }
                        content_rels.push(rel);
                    }
                }
                let content_events: Vec<UnifiedTimelineEvent> = detail
                    .timeline_events
                    .into_iter()
                    .filter(|ev| {
                        matches!(
                            ev.kind,
                            TimelineEventKind::PublicPost
                                | TimelineEventKind::PublicComment
                                | TimelineEventKind::ContentEditConfirmed
                                | TimelineEventKind::ContentNoLongerVisible
                                | TimelineEventKind::ConfirmedDeletion
                        )
                    })
                    .collect();
                Ok(CrossPlatformQueryResult {
                    case_id: case_id.clone(),
                    query_label: "CONTENT_BY_ENTITY",
                    summary_notes: vec![format!(
                        "Found {} content link(s) and {} post/comment timeline event(s)",
                        content_rels.len(),
                        content_events.len()
                    )],
                    entities,
                    relationships: content_rels,
                    timeline_events: content_events,
                })
            }
            CrossPlatformQueryKind::ActivityTimeline {
                entity_id,
                platform,
                limit,
            } => {
                let bounded = if limit == 0 { 100 } else { limit.min(200) };
                let plat_norm = platform.as_deref().map(|p| p.trim().to_ascii_lowercase());
                let timeline = self
                    .build_unified_case_timeline(access_ctx, ledger, case_id)
                    .await?;
                let filtered: Vec<UnifiedTimelineEvent> = timeline
                    .events
                    .into_iter()
                    .filter(|ev| {
                        entity_id
                            .as_ref()
                            .is_none_or(|eid| ev.related_entity_ids.iter().any(|x| x == eid))
                    })
                    .filter(|ev| {
                        plat_norm
                            .as_deref()
                            .is_none_or(|p| ev.platform.to_ascii_lowercase().contains(p))
                    })
                    .take(bounded)
                    .collect();

                Ok(CrossPlatformQueryResult {
                    case_id: case_id.clone(),
                    query_label: "ACTIVITY_TIMELINE",
                    entities: Vec::new(),
                    relationships: Vec::new(),
                    summary_notes: vec![format!(
                        "Returned {} timeline event(s); unavailable source timestamps remain explicitly marked",
                        filtered.len()
                    )],
                    timeline_events: filtered,
                })
            }
            CrossPlatformQueryKind::ConflictingEvidence => {
                let rels = self
                    .list_case_relationships(access_ctx, case_id, None, None, true, 100, 0)
                    .await?;
                Ok(CrossPlatformQueryResult {
                    case_id: case_id.clone(),
                    query_label: "CONFLICTING_EVIDENCE",
                    entities: Vec::new(),
                    summary_notes: vec![format!(
                        "Identified {} relationship edge(s) with unresolved conflicting evidentiary indicators",
                        rels.len()
                    )],
                    relationships: rels,
                    timeline_events: Vec::new(),
                })
            }
            CrossPlatformQueryKind::MultiSourceEntities { min_sources } => {
                let threshold = min_sources.max(2);
                let entities = self
                    .list_case_entities(access_ctx, case_id, None, 100, 0)
                    .await?;
                let matched: Vec<IntelEntity> = entities
                    .into_iter()
                    .filter(|e| {
                        let ind = independent_evidence_count(e.evidence_refs());
                        e.source_platforms().len() >= threshold || ind >= threshold
                    })
                    .collect();
                Ok(CrossPlatformQueryResult {
                    case_id: case_id.clone(),
                    query_label: "MULTI_SOURCE_ENTITIES",
                    summary_notes: vec![format!(
                        "Identified {} entity node(s) corroborated by >= {threshold} independent artifacts or platforms",
                        matched.len()
                    )],
                    entities: matched,
                    relationships: Vec::new(),
                    timeline_events: Vec::new(),
                })
            }
        }
    }

    async fn load_verified_case_inputs(
        &self,
        actor_id: &InvestigatorId,
        origin: anviksha_security::RequestOrigin,
        ledger: &mut CustodyLedger,
        case_id: &CaseId,
        accessed_at: Timestamp,
    ) -> EngineResult<(Vec<Finding>, Vec<CollectionSnapshot>)> {
        let raw_findings = FindingRepository::list_by_case(self.pool(), case_id)
            .await
            .map_err(EngineError::StorageFailed)?;

        let mut enriched_findings =
            Vec::with_capacity(raw_findings.len().min(MAX_CASE_FINDINGS_READ));
        let mut snapshots = Vec::new();
        let mut evidence_case_cache: std::collections::HashMap<String, Option<CaseId>> =
            std::collections::HashMap::new();

        for (idx, finding) in raw_findings
            .into_iter()
            .take(MAX_CASE_FINDINGS_READ)
            .enumerate()
        {
            if finding.case_id() != case_id {
                return Err(EngineError::IntelFailed(
                    anviksha_intel::IntelError::CrossCaseBoundaryViolation {
                        expected_case: case_id.as_str().to_owned(),
                        actual_case: finding.case_id().as_str().to_owned(),
                    },
                ));
            }

            // Ensure evidence metadata exists inside the SAME case.
            let meta = EvidenceMetadataRepository::get_by_id(
                self.pool(),
                finding.evidence().evidence_id(),
            )
            .await
            .map_err(EngineError::StorageFailed)?;
            if &meta.case_id != case_id {
                return Err(EngineError::IntelFailed(
                    anviksha_intel::IntelError::CrossCaseBoundaryViolation {
                        expected_case: case_id.as_str().to_owned(),
                        actual_case: meta.case_id.as_str().to_owned(),
                    },
                ));
            }
            evidence_case_cache.insert(
                meta.evidence.evidence_id().as_str().to_owned(),
                Some(meta.case_id.clone()),
            );

            if !finding.evidence().has_captured_payload() {
                enriched_findings.push(finding);
                continue;
            }

            let ledger_seq = ledger.events().len();
            let mut custody_ts = accessed_at;
            if let Some(last_ev) = ledger
                .events_for_evidence(finding.evidence().evidence_id())
                .last()
            {
                if custody_ts < last_ev.timestamp() {
                    custody_ts = last_ev.timestamp();
                }
            }

            let verify_eid = CustodyEventId::new(format!(
                "ce-iv-{}-{idx}-{ledger_seq}",
                bounded_id_part(finding.evidence().evidence_id().as_str(), 40),
            ))
            .map_err(EngineError::EvidenceFailed)?;
            let access_eid = CustodyEventId::new(format!(
                "ce-ia-{}-{idx}-{ledger_seq}",
                bounded_id_part(finding.evidence().evidence_id().as_str(), 40),
            ))
            .map_err(EngineError::EvidenceFailed)?;

            match self
                .vault()
                .open_controlled_read(
                    self.pool(),
                    ledger,
                    finding.evidence().evidence_id(),
                    actor_id,
                    origin,
                    verify_eid,
                    access_eid,
                    custody_ts,
                    "cross-platform intelligence extraction",
                )
                .await
            {
                Ok(reader) => {
                    let mut buf = Vec::new();
                    reader
                        .into_reader()
                        .take(MAX_VAULT_JSON_BYTES + 1)
                        .read_to_end(&mut buf)
                        .map_err(|_| EngineError::InvalidRequest {
                            field: "evidence_payload",
                            reason: "failed reading verified evidence stream",
                        })?;
                    if buf.len() as u64 > MAX_VAULT_JSON_BYTES {
                        return Err(EngineError::InvalidRequest {
                            field: "evidence_payload",
                            reason: "vault snapshot exceeds maximum bounded correlation read size",
                        });
                    }
                    if let Ok(json_val) = serde_json::from_slice::<Value>(&buf) {
                        if let Some(snap_val) = json_val.get("structured_payload") {
                            if let Ok(mut snap) =
                                serde_json::from_value::<CollectionSnapshot>(snap_val.clone())
                            {
                                rebind_snapshot_evidence_refs(
                                    self.pool(),
                                    case_id,
                                    finding.evidence(),
                                    &mut snap,
                                    &mut evidence_case_cache,
                                )
                                .await?;
                                snapshots.push(snap);
                            } else if let Ok(mut hist) =
                                serde_json::from_value::<HistoricalActivity>(snap_val.clone())
                            {
                                rebind_single_evidence_ref(
                                    self.pool(),
                                    case_id,
                                    finding.evidence(),
                                    &mut hist.evidence,
                                    &mut evidence_case_cache,
                                )
                                .await?;
                                snapshots.push(wrap_historical_as_snapshot(&finding, hist));
                            } else if let Some(enriched) =
                                enrich_finding_from_vault_json(&finding, snap_val)
                            {
                                enriched_findings.push(enriched);
                                continue;
                            }
                        }
                    }
                    enriched_findings.push(finding);
                }
                Err(EvidenceError::IntegrityMismatch { evidence_id }) => {
                    // Fail closed whenever vaulted evidence integrity verification fails!
                    return Err(EngineError::EvidenceFailed(
                        EvidenceError::IntegrityMismatch { evidence_id },
                    ));
                }
                Err(EvidenceError::VerificationUnavailable { .. }) => {
                    // Metadata-only findings without vaulted bytes still preserve finding-level evidence,
                    // while never inventing vault payloads.
                    enriched_findings.push(finding);
                }
                Err(other) => return Err(EngineError::EvidenceFailed(other)),
            }
        }

        Ok((enriched_findings, snapshots))
    }
}

fn wrap_historical_as_snapshot(finding: &Finding, hist: HistoricalActivity) -> CollectionSnapshot {
    CollectionSnapshot {
        snapshot_id: format!("hist-wrap-{}", finding.id().as_str()),
        case_id: finding.case_id().clone(),
        investigation_id: finding.collection().investigation_id().clone(),
        collected_at: finding.collection().collected_at(),
        collector_source: finding.source().clone(),
        target_locator: finding.source().locator().clone(),
        status: finding.status(),
        confidence: finding.confidence().clone(),
        evidence: finding.evidence().clone(),
        posts: Vec::new(),
        comments: Vec::new(),
        revisions: Vec::new(),
        media_references: Vec::new(),
        historical_records: vec![hist],
        completeness: None,
    }
}

/// Rebinds ephemeral connector-local evidence references inside a vaulted snapshot
/// (for example `bsky-cap-...` generated before `EvidenceVault` persistence) to the
/// SHA-256-verified parent finding evidence row while preserving existing same-case
/// `evidence_metadata` IDs and rejecting any cross-case reference.
async fn rebind_snapshot_evidence_refs(
    pool: &anviksha_storage::DatabasePool,
    case_id: &CaseId,
    fallback_verified: &anviksha_core::EvidenceReference,
    snap: &mut CollectionSnapshot,
    cache: &mut std::collections::HashMap<String, Option<CaseId>>,
) -> EngineResult<()> {
    rebind_single_evidence_ref(pool, case_id, fallback_verified, &mut snap.evidence, cache).await?;
    for post in &mut snap.posts {
        rebind_single_evidence_ref(pool, case_id, fallback_verified, &mut post.evidence, cache)
            .await?;
    }
    for comment in &mut snap.comments {
        rebind_single_evidence_ref(
            pool,
            case_id,
            fallback_verified,
            &mut comment.evidence,
            cache,
        )
        .await?;
    }
    for rev in &mut snap.revisions {
        rebind_single_evidence_ref(pool, case_id, fallback_verified, &mut rev.evidence, cache)
            .await?;
    }
    for hist in &mut snap.historical_records {
        rebind_single_evidence_ref(pool, case_id, fallback_verified, &mut hist.evidence, cache)
            .await?;
    }
    Ok(())
}

async fn rebind_single_evidence_ref(
    pool: &anviksha_storage::DatabasePool,
    case_id: &CaseId,
    fallback_verified: &anviksha_core::EvidenceReference,
    target: &mut anviksha_core::EvidenceReference,
    cache: &mut std::collections::HashMap<String, Option<CaseId>>,
) -> EngineResult<()> {
    let target_id = target.evidence_id().as_str();
    if target_id == fallback_verified.evidence_id().as_str() {
        return Ok(());
    }

    let owner_case = if let Some(cached) = cache.get(target_id) {
        cached.clone()
    } else {
        let fetched = match EvidenceMetadataRepository::get_by_id(pool, target.evidence_id()).await
        {
            Ok(meta) => Some(meta.case_id),
            Err(StorageError::RecordNotFound { .. }) => None,
            Err(err) => return Err(EngineError::StorageFailed(err)),
        };
        cache.insert(target_id.to_owned(), fetched.clone());
        fetched
    };

    match owner_case {
        Some(ref existing_case) if existing_case == case_id => Ok(()),
        Some(existing_case) => Err(EngineError::IntelFailed(
            anviksha_intel::IntelError::CrossCaseBoundaryViolation {
                expected_case: case_id.as_str().to_owned(),
                actual_case: existing_case.as_str().to_owned(),
            },
        )),
        None => {
            *target = fallback_verified.clone();
            Ok(())
        }
    }
}

fn enrich_finding_from_vault_json(finding: &Finding, payload_val: &Value) -> Option<Finding> {
    let FindingPayload::Present {
        summary,
        attributes,
    } = finding.payload()
    else {
        return None;
    };

    let kind = payload_val.get("kind").and_then(Value::as_str)?;
    let mut extra = attributes.clone();
    let mut push_text = |key: &str, val: Option<&str>| {
        if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(attr) = FindingAttribute::new(key, AttributeValue::Text(v.to_owned())) {
                extra.push(attr);
            }
        }
    };

    match kind {
        "PROFILE" => {
            push_text(
                "username",
                payload_val.get("handle").and_then(Value::as_str),
            );
            push_text(
                "display_name",
                payload_val.get("display_name").and_then(Value::as_str),
            );
            push_text(
                "profile_url",
                payload_val.get("profile_url").and_then(Value::as_str),
            );
            push_text(
                "account_id",
                payload_val.get("account_id").and_then(Value::as_str),
            );
        }
        "POST" => {
            push_text(
                "post_url",
                payload_val.get("post_url").and_then(Value::as_str),
            );
            push_text(
                "username",
                payload_val.get("author_handle").and_then(Value::as_str),
            );
        }
        "INFRASTRUCTURE" => {
            let target = payload_val.get("target").and_then(Value::as_str);
            if let Some(t) = target {
                if t.contains('.') && !t.starts_with("CVE-") {
                    push_text("domain", Some(t));
                }
            }
            push_text("cve_id", payload_val.get("cve_id").and_then(Value::as_str));
            if let Some(refs) = payload_val.get("references").and_then(Value::as_array) {
                if let Some(first_url) = refs.first().and_then(Value::as_str) {
                    push_text("reference_url", Some(first_url));
                }
            }
        }
        _ => return None,
    }

    Finding::try_new(FindingSpec {
        id: finding.id().clone(),
        case_id: finding.case_id().clone(),
        finding_type: finding.finding_type().clone(),
        source: finding.source().clone(),
        collection: finding.collection().clone(),
        confidence: finding.confidence().clone(),
        evidence: finding.evidence().clone(),
        status: finding.status(),
        severity: finding.severity(),
        payload: FindingPayload::Present {
            summary: summary.clone(),
            attributes: extra,
        },
    })
    .ok()
}

fn enforce_case_permission(
    policy: &PolicyEngine,
    access_ctx: Option<&AccessContext>,
    perm: Permission,
    case_id: &CaseId,
) -> EngineResult<()> {
    policy
        .enforce(
            access_ctx,
            &AuthorizationRequest::for_case(perm, case_id.clone()),
        )
        .map(|_| ())
        .map_err(EngineError::AuthorizationDenied)
}

fn require_actor(access_ctx: Option<&AccessContext>) -> EngineResult<&AccessContext> {
    access_ctx.ok_or(EngineError::AuthorizationDenied(
        anviksha_security::SecurityError::MissingAccessContext,
    ))
}

fn map_intel_storage_err(err: StorageError) -> EngineError {
    match err {
        StorageError::RecordNotFound { entity } => EngineError::NotFound { entity },
        other => EngineError::StorageFailed(other),
    }
}

fn entity_to_persisted(
    entity: &IntelEntity,
    now: Timestamp,
) -> EngineResult<PersistedEntityRecord> {
    let value_json =
        serde_json::to_string(entity.value()).map_err(|_| EngineError::InvalidRequest {
            field: "entity.value",
            reason: "failed serializing entity value",
        })?;
    let source_platforms_json = serde_json::to_string(entity.source_platforms()).map_err(|_| {
        EngineError::InvalidRequest {
            field: "entity.source_platforms",
            reason: "failed serializing source_platforms",
        }
    })?;
    let source_locators_json = serde_json::to_string(entity.source_locators()).map_err(|_| {
        EngineError::InvalidRequest {
            field: "entity.source_locators",
            reason: "failed serializing source_locators",
        }
    })?;
    let public_identifiers_json =
        serde_json::to_string(entity.public_identifiers()).map_err(|_| {
            EngineError::InvalidRequest {
                field: "entity.public_identifiers",
                reason: "failed serializing public_identifiers",
            }
        })?;
    let organizations_json =
        serde_json::to_string(entity.organizations()).map_err(|_| EngineError::InvalidRequest {
            field: "entity.organizations",
            reason: "failed serializing organizations",
        })?;

    Ok(PersistedEntityRecord {
        entity_id: entity.id().as_str().to_owned(),
        case_id: entity.case_id().clone(),
        entity_type: entity.entity_type().as_str().to_owned(),
        redacted_label: entity.value().redacted_descriptor(),
        value_json,
        source_platforms_json,
        source_locators_json,
        public_identifiers_json,
        organizations_json,
        data_origin: data_origin_to_str(entity.data_origin()).to_owned(),
        classification: match entity.classification() {
            anviksha_core::EvidenceClassification::PublicOsint => "PUBLIC_OSINT",
            anviksha_core::EvidenceClassification::AuthorizedPrivate => "AUTHORIZED_PRIVATE",
        }
        .to_owned(),
        confidence_level: entity.confidence().level().as_str().to_owned(),
        confidence_rationale: entity.confidence().rationale().to_owned(),
        first_observed: entity.first_observed(),
        last_observed: entity.last_observed(),
        created_at: now,
        updated_at: now,
        evidence_ids: entity
            .evidence_refs()
            .iter()
            .map(|r| r.evidence_id().clone())
            .collect(),
    })
}

fn relationship_to_persisted(
    rel: &IntelRelationship,
    now: Timestamp,
) -> EngineResult<PersistedRelationshipRecord> {
    let observed_at_json =
        serde_json::to_string(rel.observed_at()).map_err(|_| EngineError::InvalidRequest {
            field: "relationship.observed_at",
            reason: "failed serializing source timestamp",
        })?;
    let origins: Vec<&'static str> = rel
        .data_origins()
        .iter()
        .map(|o| data_origin_to_str(*o))
        .collect();
    let data_origins_json =
        serde_json::to_string(&origins).map_err(|_| EngineError::InvalidRequest {
            field: "relationship.data_origins",
            reason: "failed serializing data_origins",
        })?;
    let source_platforms_json =
        serde_json::to_string(rel.source_platforms()).map_err(|_| EngineError::InvalidRequest {
            field: "relationship.source_platforms",
            reason: "failed serializing source_platforms",
        })?;
    let source_references_json = serde_json::to_string(rel.source_references()).map_err(|_| {
        EngineError::InvalidRequest {
            field: "relationship.source_references",
            reason: "failed serializing source_references",
        }
    })?;
    let signals_json =
        serde_json::to_string(rel.signals()).map_err(|_| EngineError::InvalidRequest {
            field: "relationship.signals",
            reason: "failed serializing signals",
        })?;
    let conflicts_json =
        serde_json::to_string(rel.conflicts()).map_err(|_| EngineError::InvalidRequest {
            field: "relationship.conflicts",
            reason: "failed serializing conflicts",
        })?;

    Ok(PersistedRelationshipRecord {
        relationship_id: rel.id().as_str().to_owned(),
        case_id: rel.case_id().clone(),
        relationship_type: rel.relationship_type().as_str().to_owned(),
        source_entity_id: rel.source_entity_id().as_str().to_owned(),
        target_entity_id: rel.target_entity_id().as_str().to_owned(),
        classification: rel.classification().as_str().to_owned(),
        score: i32::from(rel.score().value()),
        confidence_level: rel.confidence().level().as_str().to_owned(),
        confidence_rationale: rel.confidence().rationale().to_owned(),
        observed_at_json,
        collection_timestamp: rel.collection_timestamp(),
        data_origins_json,
        source_platforms_json,
        source_references_json,
        signals_json,
        conflicts_json,
        has_conflicts: !rel.conflicts().is_empty(),
        explanation: rel.explanation().to_owned(),
        review_state: rel.review_state().as_str().to_owned(),
        version: i64::try_from(rel.version()).unwrap_or(1),
        created_at: now,
        updated_at: now,
        evidence_ids: rel
            .evidence_refs()
            .iter()
            .map(|r| r.evidence_id().clone())
            .collect(),
    })
}

async fn persisted_to_entity(
    pool: &anviksha_storage::DatabasePool,
    rec: &PersistedEntityRecord,
) -> EngineResult<IntelEntity> {
    let id = EntityId::new(&rec.entity_id).map_err(EngineError::IntelFailed)?;
    let value: EntityValue = serde_json::from_str(&rec.value_json).map_err(|_| {
        EngineError::StorageFailed(StorageError::MappingFailure {
            entity: "IntelEntity",
            field: "value_json",
            reason: "invalid serialized EntityValue JSON",
        })
    })?;
    let source_platforms: Vec<String> =
        serde_json::from_str(&rec.source_platforms_json).unwrap_or_default();
    let source_locators: Vec<String> =
        serde_json::from_str(&rec.source_locators_json).unwrap_or_default();
    let public_identifiers: Vec<String> =
        serde_json::from_str(&rec.public_identifiers_json).unwrap_or_default();
    let organizations: Vec<String> =
        serde_json::from_str(&rec.organizations_json).unwrap_or_default();

    let data_origin = parse_data_origin(&rec.data_origin)?;
    let confidence = ConfidenceAssessment::new(
        parse_confidence_level(&rec.confidence_level)?,
        &rec.confidence_rationale,
    )
    .map_err(EngineError::DomainViolation)?;

    let evidence_refs = load_evidence_refs(pool, &rec.evidence_ids).await?;

    IntelEntity::try_new(EntitySpec {
        id,
        case_id: rec.case_id.clone(),
        value,
        first_observed: rec.first_observed,
        last_observed: rec.last_observed,
        evidence_refs,
        data_origin,
        confidence,
    })
    .map_err(EngineError::IntelFailed)
    .map(|ent| {
        ent.with_provenance(
            source_platforms,
            source_locators,
            public_identifiers,
            organizations,
        )
    })
}

async fn persisted_to_relationship(
    pool: &anviksha_storage::DatabasePool,
    rec: &PersistedRelationshipRecord,
    decisions: &[PersistedRelationshipDecisionRecord],
) -> EngineResult<IntelRelationship> {
    let id = RelationshipId::new(&rec.relationship_id).map_err(EngineError::IntelFailed)?;
    let rel_type = parse_relationship_type(&rec.relationship_type)?;
    let src = EntityId::new(&rec.source_entity_id).map_err(EngineError::IntelFailed)?;
    let dst = EntityId::new(&rec.target_entity_id).map_err(EngineError::IntelFailed)?;
    let classification = parse_classification(&rec.classification)?;
    let review_state =
        RelationshipReviewState::parse(&rec.review_state).map_err(EngineError::IntelFailed)?;

    let observed_at: SourceTimestamp =
        serde_json::from_str(&rec.observed_at_json).unwrap_or_else(|_| {
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
        });
    let origin_strs: Vec<String> = serde_json::from_str(&rec.data_origins_json).unwrap_or_default();
    let mut data_origins = Vec::with_capacity(origin_strs.len());
    for s in origin_strs {
        data_origins.push(parse_data_origin(&s)?);
    }
    if data_origins.is_empty() {
        data_origins.push(DataOrigin::PublicWeb);
    }
    let source_platforms: Vec<String> =
        serde_json::from_str(&rec.source_platforms_json).unwrap_or_default();
    let source_references: Vec<String> =
        serde_json::from_str(&rec.source_references_json).unwrap_or_default();
    let signals: Vec<CorrelationSignal> =
        serde_json::from_str(&rec.signals_json).unwrap_or_default();
    let conflicts: Vec<ConflictIndicator> =
        serde_json::from_str(&rec.conflicts_json).unwrap_or_default();

    let confidence = ConfidenceAssessment::new(
        parse_confidence_level(&rec.confidence_level)?,
        &rec.confidence_rationale,
    )
    .map_err(EngineError::DomainViolation)?;

    let evidence_refs = load_evidence_refs(pool, &rec.evidence_ids).await?;
    let parsed_decisions = decisions
        .iter()
        .map(persisted_to_decision)
        .collect::<EngineResult<Vec<_>>>()?;

    IntelRelationship::try_new(RelationshipSpec {
        id,
        case_id: rec.case_id.clone(),
        relationship_type: rel_type,
        source_entity_id: src,
        target_entity_id: dst,
        evidence_refs,
        confidence,
        classification,
        observed_at,
        data_origins,
        explanation: rec.explanation.clone(),
    })
    .map_err(EngineError::IntelFailed)
    .map(|rel| {
        rel.with_correlation_details(
            CorrelationScore::new(u8::try_from(rec.score.clamp(0, 100)).unwrap_or(0)),
            signals,
            conflicts,
        )
        .with_source_provenance(
            source_platforms,
            source_references,
            rec.collection_timestamp,
        )
        .with_persisted_review(
            review_state,
            u64::try_from(rec.version.max(1)).unwrap_or(1),
            parsed_decisions,
        )
    })
}

fn persisted_to_decision(
    rec: &PersistedRelationshipDecisionRecord,
) -> EngineResult<InvestigatorDecision> {
    InvestigatorDecision::try_new(
        &rec.decision_id,
        rec.case_id.clone(),
        RelationshipId::new(&rec.relationship_id).map_err(EngineError::IntelFailed)?,
        RelationshipReviewState::parse(&rec.previous_state).map_err(EngineError::IntelFailed)?,
        RelationshipReviewState::parse(&rec.new_state).map_err(EngineError::IntelFailed)?,
        rec.investigator_id.clone(),
        rec.decided_at,
        &rec.reason,
    )
    .map_err(EngineError::IntelFailed)
}

fn persisted_to_history(
    rec: &PersistedCorrelationHistoryRecord,
) -> EngineResult<CorrelationHistoryEntry> {
    Ok(CorrelationHistoryEntry {
        history_id: rec.history_id.clone(),
        case_id: rec.case_id.clone(),
        relationship_id: RelationshipId::new(&rec.relationship_id)
            .map_err(EngineError::IntelFailed)?,
        assessed_at: rec.assessed_at,
        score: CorrelationScore::new(u8::try_from(rec.score.clamp(0, 100)).unwrap_or(0)),
        classification: parse_classification(&rec.classification)?,
        independent_evidence_count: usize::try_from(rec.independent_evidence_count.max(0))
            .unwrap_or(0),
        signals: serde_json::from_str(&rec.signals_json).unwrap_or_default(),
        conflicts: serde_json::from_str(&rec.conflicts_json).unwrap_or_default(),
        note: rec.note.clone(),
    })
}

async fn load_evidence_refs(
    pool: &anviksha_storage::DatabasePool,
    ids: &[EvidenceId],
) -> EngineResult<Vec<EvidenceReference>> {
    let mut refs = Vec::with_capacity(ids.len());
    for ev_id in ids {
        let meta = EvidenceMetadataRepository::get_by_id(pool, ev_id)
            .await
            .map_err(EngineError::StorageFailed)?;
        refs.push(meta.evidence);
    }
    Ok(refs)
}

fn data_origin_to_str(origin: DataOrigin) -> &'static str {
    match origin {
        DataOrigin::PublicWeb => "PUBLIC_WEB",
        DataOrigin::PublicRegistry => "PUBLIC_REGISTRY",
        DataOrigin::AuthorizedApi => "AUTHORIZED_API",
        DataOrigin::AccountOwnerExport => "ACCOUNT_OWNER_EXPORT",
        DataOrigin::LegalSubmission => "LEGAL_SUBMISSION",
    }
}

fn parse_data_origin(raw: &str) -> EngineResult<DataOrigin> {
    match raw {
        "PUBLIC_WEB" => Ok(DataOrigin::PublicWeb),
        "PUBLIC_REGISTRY" => Ok(DataOrigin::PublicRegistry),
        "AUTHORIZED_API" => Ok(DataOrigin::AuthorizedApi),
        "ACCOUNT_OWNER_EXPORT" => Ok(DataOrigin::AccountOwnerExport),
        "LEGAL_SUBMISSION" => Ok(DataOrigin::LegalSubmission),
        _ => Err(EngineError::StorageFailed(StorageError::MappingFailure {
            entity: "Intel",
            field: "data_origin",
            reason: "unrecognized data_origin",
        })),
    }
}

fn parse_confidence_level(raw: &str) -> EngineResult<ConfidenceLevel> {
    match raw {
        "UNKNOWN" => Ok(ConfidenceLevel::Unknown),
        "LOW" => Ok(ConfidenceLevel::Low),
        "MEDIUM" => Ok(ConfidenceLevel::Medium),
        "HIGH" => Ok(ConfidenceLevel::High),
        _ => Err(EngineError::StorageFailed(StorageError::MappingFailure {
            entity: "Intel",
            field: "confidence_level",
            reason: "unrecognized confidence_level",
        })),
    }
}

fn parse_relationship_type(raw: &str) -> EngineResult<RelationshipType> {
    match raw {
        "USERNAME_OBSERVED_ON_PROFILE" => Ok(RelationshipType::UsernameObservedOnProfile),
        "PROFILE_LINKED_TO_DOMAIN" => Ok(RelationshipType::ProfileLinkedToDomain),
        "PROFILE_PUBLISHED_CONTENT" => Ok(RelationshipType::ProfilePublishedContent),
        "EMAIL_OBSERVED_IN_EVIDENCE" => Ok(RelationshipType::EmailObservedInEvidence),
        "PHONE_OBSERVED_IN_EVIDENCE" => Ok(RelationshipType::PhoneObservedInEvidence),
        "DOMAIN_RESOLVES_TO_IP" => Ok(RelationshipType::DomainResolvesToIp),
        "PROFILES_SHARE_OBSERVED_ATTRIBUTE" => Ok(RelationshipType::ProfilesShareObservedAttribute),
        "ENTITY_SUPPORTED_BY_EVIDENCE" => Ok(RelationshipType::EntitySupportedByEvidence),
        "ORGANIZATION_ASSOCIATED_WITH_DOMAIN" => {
            Ok(RelationshipType::OrganizationAssociatedWithDomain)
        }
        "PROFILE_ASSOCIATED_WITH_ORGANIZATION" => {
            Ok(RelationshipType::ProfileAssociatedWithOrganization)
        }
        _ => Err(EngineError::StorageFailed(StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "relationship_type",
            reason: "unrecognized relationship_type",
        })),
    }
}

fn parse_classification(raw: &str) -> EngineResult<CorrelationClassification> {
    match raw {
        "STRONG_EVIDENCE" => Ok(CorrelationClassification::StrongEvidence),
        "MODERATE_EVIDENCE" => Ok(CorrelationClassification::ModerateEvidence),
        "WEAK_INDICATOR" => Ok(CorrelationClassification::WeakIndicator),
        "INSUFFICIENT_EVIDENCE" => Ok(CorrelationClassification::InsufficientEvidence),
        "CONFLICTING_EVIDENCE" => Ok(CorrelationClassification::ConflictingEvidence),
        _ => Err(EngineError::StorageFailed(StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "classification",
            reason: "unrecognized classification",
        })),
    }
}

fn bounded_id_part(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(max_len)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_intel_audit_event(
    event_id: &str,
    ctx: &AccessContext,
    action: AuditAction,
    resource_type: AuditResourceType,
    resource_id: &str,
    case_id: &CaseId,
    timestamp: Timestamp,
    reason: &str,
    metadata_pairs: &[(&str, &str)],
) -> EngineResult<AuditEvent> {
    let mut meta = AuditMetadata::new();
    for (k, v) in metadata_pairs {
        let _ = meta.insert(*k, *v);
    }
    AuditEvent::try_new(AuditEventSpec {
        event_id: AuditEventId::new(event_id).map_err(EngineError::AuthorizationDenied)?,
        actor_id: Some(ctx.actor().id().clone()),
        action,
        resource_type,
        resource_id: Some(resource_id.to_owned()),
        case_id: Some(case_id.clone()),
        decision: AuditDecision::Allowed,
        timestamp,
        reason: reason.to_owned(),
        origin: ctx.origin(),
        metadata: meta,
    })
    .map_err(EngineError::AuthorizationDenied)
}

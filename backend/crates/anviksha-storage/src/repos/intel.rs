//! Persistent repository for case-scoped intelligence entities, relationships,
//! evidence links, correlation history, and investigator review decisions.
//!
//! All SQL statements are static and parameterized, enforce strict case isolation
//! through composite foreign keys, never overwrite `REJECTED` edges back to
//! `SUGGESTED` or `ACCEPTED`, and use optimistic versioning for review decisions.

use anviksha_core::{CaseId, EvidenceId, InvestigatorId, Timestamp};
use sqlx::{PgConnection, Row, SqliteConnection};

use crate::codec::parse_timestamp;
use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Persisted intelligence entity record coupled with verified case-local evidence IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedEntityRecord {
    pub entity_id: String,
    pub case_id: CaseId,
    pub entity_type: String,
    pub redacted_label: String,
    pub value_json: String,
    pub source_platforms_json: String,
    pub source_locators_json: String,
    pub public_identifiers_json: String,
    pub organizations_json: String,
    pub data_origin: String,
    pub classification: String,
    pub confidence_level: String,
    pub confidence_rationale: String,
    pub first_observed: Option<Timestamp>,
    pub last_observed: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub evidence_ids: Vec<EvidenceId>,
}

/// Persisted intelligence relationship edge with provenance, scoring, conflicts, and review state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRelationshipRecord {
    pub relationship_id: String,
    pub case_id: CaseId,
    pub relationship_type: String,
    pub source_entity_id: String,
    pub target_entity_id: String,
    pub classification: String,
    pub score: i32,
    pub confidence_level: String,
    pub confidence_rationale: String,
    pub observed_at_json: String,
    pub collection_timestamp: Option<Timestamp>,
    pub data_origins_json: String,
    pub source_platforms_json: String,
    pub source_references_json: String,
    pub signals_json: String,
    pub conflicts_json: String,
    pub has_conflicts: bool,
    pub explanation: String,
    pub review_state: String,
    pub version: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub evidence_ids: Vec<EvidenceId>,
}

/// Append-only history entry recording a correlation run assessment for an edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedCorrelationHistoryRecord {
    pub history_id: String,
    pub case_id: CaseId,
    pub relationship_id: String,
    pub assessed_at: Timestamp,
    pub score: i32,
    pub classification: String,
    pub independent_evidence_count: i64,
    pub signals_json: String,
    pub conflicts_json: String,
    pub note: String,
}

/// Append-only human review decision record for an intelligence relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRelationshipDecisionRecord {
    pub decision_id: String,
    pub case_id: CaseId,
    pub relationship_id: String,
    pub previous_state: String,
    pub new_state: String,
    pub investigator_id: InvestigatorId,
    pub decided_at: Timestamp,
    pub reason: String,
}

/// Bounded filter parameters for querying relationships within a single case.
#[derive(Debug, Clone, Default)]
pub struct IntelRelationshipFilter {
    pub review_state: Option<String>,
    pub classification: Option<String>,
    pub has_conflicts_only: bool,
    pub entity_id: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

impl IntelRelationshipFilter {
    fn normalized_bounds(&self) -> (i64, i64) {
        let limit = if self.limit <= 0 {
            50
        } else {
            self.limit.min(100)
        };
        let offset = self.offset.max(0);
        (limit, offset)
    }
}

/// Repository operations for persistent case intelligence graphs and investigator reviews.
pub struct IntelGraphRepository;

impl IntelGraphRepository {
    /// Inserts or updates a case-scoped entity and attaches all referenced evidence links.
    pub async fn upsert_entity<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        entity: &PersistedEntityRecord,
    ) -> StorageResult<()> {
        validate_entity_record(entity)?;
        match exec.into() {
            QueryExecutor::Pool(pool) => {
                let mut tx = pool.begin_tx().await?;
                match tx.inner_mut() {
                    TxInner::Sqlite(conn) => upsert_entity_sqlite(&mut *conn, entity).await?,
                    TxInner::Postgres(conn) => upsert_entity_pg(&mut *conn, entity).await?,
                }
                tx.commit().await
            }
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => upsert_entity_sqlite(&mut *conn, entity).await,
                TxInner::Postgres(conn) => upsert_entity_pg(&mut *conn, entity).await,
            },
        }
    }

    /// Inserts or updates a relationship edge while preserving prior `REJECTED` review state
    /// and never auto-promoting `SUGGESTED` to `ACCEPTED`.
    pub async fn upsert_relationship<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        rel: &PersistedRelationshipRecord,
    ) -> StorageResult<PersistedRelationshipRecord> {
        validate_relationship_record(rel)?;
        match exec.into() {
            QueryExecutor::Pool(pool) => {
                let mut tx = pool.begin_tx().await?;
                let saved = match tx.inner_mut() {
                    TxInner::Sqlite(conn) => upsert_relationship_sqlite(&mut *conn, rel).await?,
                    TxInner::Postgres(conn) => upsert_relationship_pg(&mut *conn, rel).await?,
                };
                tx.commit().await?;
                Ok(saved)
            }
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => upsert_relationship_sqlite(&mut *conn, rel).await,
                TxInner::Postgres(conn) => upsert_relationship_pg(&mut *conn, rel).await,
            },
        }
    }

    /// Appends a correlation history entry for an existing case relationship edge.
    pub async fn record_correlation_history<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        entry: &PersistedCorrelationHistoryRecord,
    ) -> StorageResult<()> {
        if !(0..=100).contains(&entry.score) || entry.independent_evidence_count < 0 {
            return Err(StorageError::ConstraintViolation {
                entity: "CorrelationHistory",
                reason: "score must be 0..=100 and independent_evidence_count >= 0",
            });
        }
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "CorrelationHistory", "intel.history.acquire")
                    })?;
                    insert_history_sqlite(&mut conn, entry).await
                }
                PoolInner::Postgres(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "CorrelationHistory", "intel.history.acquire")
                    })?;
                    insert_history_pg(&mut conn, entry).await
                }
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => insert_history_sqlite(&mut *conn, entry).await,
                TxInner::Postgres(conn) => insert_history_pg(&mut *conn, entry).await,
            },
        }
    }

    /// Atomically applies an investigator review decision with optimistic version checking.
    pub async fn apply_review_decision<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        decision: &PersistedRelationshipDecisionRecord,
        expected_version: i64,
    ) -> StorageResult<PersistedRelationshipRecord> {
        if decision.reason.trim().is_empty() {
            return Err(StorageError::ConstraintViolation {
                entity: "RelationshipDecision",
                reason: "review decision requires a non-empty reason",
            });
        }
        if !is_valid_review_state(&decision.new_state) || expected_version < 1 {
            return Err(StorageError::ConstraintViolation {
                entity: "RelationshipDecision",
                reason: "invalid review_state or expected_version",
            });
        }

        match exec.into() {
            QueryExecutor::Pool(pool) => {
                let mut tx = pool.begin_tx().await?;
                let updated = match tx.inner_mut() {
                    TxInner::Sqlite(conn) => {
                        apply_decision_sqlite(&mut *conn, decision, expected_version).await?
                    }
                    TxInner::Postgres(conn) => {
                        apply_decision_pg(&mut *conn, decision, expected_version).await?
                    }
                };
                tx.commit().await?;
                Ok(updated)
            }
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => {
                    apply_decision_sqlite(&mut *conn, decision, expected_version).await
                }
                TxInner::Postgres(conn) => {
                    apply_decision_pg(&mut *conn, decision, expected_version).await
                }
            },
        }
    }

    /// Fetches a single case-scoped intelligence entity with its verified evidence IDs.
    pub async fn get_entity<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        entity_id: &str,
    ) -> StorageResult<PersistedEntityRecord> {
        match exec.into() {
            QueryExecutor::Pool(pool) => {
                match pool.inner() {
                    PoolInner::Sqlite(p) => {
                        let mut conn = p.acquire().await.map_err(|e| {
                            map_sqlx_error(&e, "IntelEntity", "intel.entity.acquire")
                        })?;
                        get_entity_sqlite(&mut conn, case_id, entity_id).await
                    }
                    PoolInner::Postgres(p) => {
                        let mut conn = p.acquire().await.map_err(|e| {
                            map_sqlx_error(&e, "IntelEntity", "intel.entity.acquire")
                        })?;
                        get_entity_pg(&mut conn, case_id, entity_id).await
                    }
                }
            }
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => get_entity_sqlite(&mut *conn, case_id, entity_id).await,
                TxInner::Postgres(conn) => get_entity_pg(&mut *conn, case_id, entity_id).await,
            },
        }
    }

    /// Lists case-scoped entities with optional entity_type filter and bounded pagination.
    pub async fn list_entities<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        entity_type: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> StorageResult<Vec<PersistedEntityRecord>> {
        let bounded_limit = if limit <= 0 { 50 } else { limit.min(100) };
        let bounded_offset = offset.max(0);
        match exec.into() {
            QueryExecutor::Pool(pool) => {
                match pool.inner() {
                    PoolInner::Sqlite(p) => {
                        let mut conn = p.acquire().await.map_err(|e| {
                            map_sqlx_error(&e, "IntelEntity", "intel.entities.acquire")
                        })?;
                        list_entities_sqlite(
                            &mut conn,
                            case_id,
                            entity_type,
                            bounded_limit,
                            bounded_offset,
                        )
                        .await
                    }
                    PoolInner::Postgres(p) => {
                        let mut conn = p.acquire().await.map_err(|e| {
                            map_sqlx_error(&e, "IntelEntity", "intel.entities.acquire")
                        })?;
                        list_entities_pg(
                            &mut conn,
                            case_id,
                            entity_type,
                            bounded_limit,
                            bounded_offset,
                        )
                        .await
                    }
                }
            }
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => {
                    list_entities_sqlite(
                        &mut *conn,
                        case_id,
                        entity_type,
                        bounded_limit,
                        bounded_offset,
                    )
                    .await
                }
                TxInner::Postgres(conn) => {
                    list_entities_pg(
                        &mut *conn,
                        case_id,
                        entity_type,
                        bounded_limit,
                        bounded_offset,
                    )
                    .await
                }
            },
        }
    }

    /// Fetches a single case-scoped relationship edge with its supporting evidence IDs.
    pub async fn get_relationship<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        relationship_id: &str,
    ) -> StorageResult<PersistedRelationshipRecord> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "IntelRelationship", "intel.relationship.acquire")
                    })?;
                    get_relationship_sqlite(&mut conn, case_id, relationship_id).await
                }
                PoolInner::Postgres(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "IntelRelationship", "intel.relationship.acquire")
                    })?;
                    get_relationship_pg(&mut conn, case_id, relationship_id).await
                }
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => {
                    get_relationship_sqlite(&mut *conn, case_id, relationship_id).await
                }
                TxInner::Postgres(conn) => {
                    get_relationship_pg(&mut *conn, case_id, relationship_id).await
                }
            },
        }
    }

    /// Lists case-scoped relationships matching the optional bounded filter.
    pub async fn list_relationships<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        filter: &IntelRelationshipFilter,
    ) -> StorageResult<Vec<PersistedRelationshipRecord>> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "IntelRelationship", "intel.relationships.acquire")
                    })?;
                    list_relationships_sqlite(&mut conn, case_id, filter).await
                }
                PoolInner::Postgres(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "IntelRelationship", "intel.relationships.acquire")
                    })?;
                    list_relationships_pg(&mut conn, case_id, filter).await
                }
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => {
                    list_relationships_sqlite(&mut *conn, case_id, filter).await
                }
                TxInner::Postgres(conn) => list_relationships_pg(&mut *conn, case_id, filter).await,
            },
        }
    }

    /// Lists all recorded investigator review decisions for a relationship in chronological order.
    pub async fn list_decisions_for_relationship<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        relationship_id: &str,
    ) -> StorageResult<Vec<PersistedRelationshipDecisionRecord>> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "RelationshipDecision", "intel.decisions.acquire")
                    })?;
                    list_decisions_sqlite(&mut conn, case_id, relationship_id).await
                }
                PoolInner::Postgres(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "RelationshipDecision", "intel.decisions.acquire")
                    })?;
                    list_decisions_pg(&mut conn, case_id, relationship_id).await
                }
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => {
                    list_decisions_sqlite(&mut *conn, case_id, relationship_id).await
                }
                TxInner::Postgres(conn) => {
                    list_decisions_pg(&mut *conn, case_id, relationship_id).await
                }
            },
        }
    }

    /// Lists bounded correlation run history entries for a relationship.
    pub async fn list_correlation_history<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        relationship_id: &str,
        limit: i64,
    ) -> StorageResult<Vec<PersistedCorrelationHistoryRecord>> {
        let bounded = if limit <= 0 { 25 } else { limit.min(100) };
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "CorrelationHistory", "intel.history.list.acquire")
                    })?;
                    list_history_sqlite(&mut conn, case_id, relationship_id, bounded).await
                }
                PoolInner::Postgres(p) => {
                    let mut conn = p.acquire().await.map_err(|e| {
                        map_sqlx_error(&e, "CorrelationHistory", "intel.history.list.acquire")
                    })?;
                    list_history_pg(&mut conn, case_id, relationship_id, bounded).await
                }
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(conn) => {
                    list_history_sqlite(&mut *conn, case_id, relationship_id, bounded).await
                }
                TxInner::Postgres(conn) => {
                    list_history_pg(&mut *conn, case_id, relationship_id, bounded).await
                }
            },
        }
    }
}

fn validate_entity_record(entity: &PersistedEntityRecord) -> StorageResult<()> {
    if entity.entity_id.trim().is_empty() || entity.evidence_ids.is_empty() {
        return Err(StorageError::ConstraintViolation {
            entity: "IntelEntity",
            reason: "entity_id and at least one supporting evidence_id are required",
        });
    }
    Ok(())
}

fn validate_relationship_record(rel: &PersistedRelationshipRecord) -> StorageResult<()> {
    if rel.relationship_id.trim().is_empty()
        || rel.evidence_ids.is_empty()
        || rel.source_entity_id == rel.target_entity_id
        || !(0..=100).contains(&rel.score)
        || !is_valid_review_state(&rel.review_state)
        || rel.explanation.trim().is_empty()
    {
        return Err(StorageError::ConstraintViolation {
            entity: "IntelRelationship",
            reason: "invalid relationship fields, self-loop, missing evidence, or invalid score",
        });
    }
    Ok(())
}

fn is_valid_review_state(raw: &str) -> bool {
    matches!(raw, "SUGGESTED" | "ACCEPTED" | "REJECTED" | "NEEDS_REVIEW")
}

async fn upsert_entity_sqlite(
    conn: &mut SqliteConnection,
    entity: &PersistedEntityRecord,
) -> StorageResult<()> {
    let existing_case: Option<String> =
        sqlx::query_scalar("SELECT case_id FROM intel_entities WHERE entity_id = ?1")
            .bind(&entity.entity_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entity.check_case"))?;

    if let Some(ref ec) = existing_case {
        if ec != entity.case_id.as_str() {
            return Err(StorageError::ConstraintViolation {
                entity: "IntelEntity",
                reason: "cross-case entity_id collision is forbidden",
            });
        }
    }

    sqlx::query(
        "INSERT INTO intel_entities (
            entity_id, case_id, entity_type, redacted_label, value_json,
            source_platforms_json, source_locators_json, public_identifiers_json, organizations_json,
            data_origin, classification, confidence_level, confidence_rationale,
            first_observed, last_observed, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
        ON CONFLICT(entity_id) DO UPDATE SET
            redacted_label = excluded.redacted_label,
            value_json = excluded.value_json,
            source_platforms_json = excluded.source_platforms_json,
            source_locators_json = excluded.source_locators_json,
            public_identifiers_json = excluded.public_identifiers_json,
            organizations_json = excluded.organizations_json,
            data_origin = CASE
                WHEN intel_entities.classification = 'AUTHORIZED_PRIVATE' THEN intel_entities.data_origin
                ELSE excluded.data_origin
            END,
            classification = CASE
                WHEN intel_entities.classification = 'AUTHORIZED_PRIVATE' OR excluded.classification = 'AUTHORIZED_PRIVATE'
                    THEN 'AUTHORIZED_PRIVATE'
                ELSE 'PUBLIC_OSINT'
            END,
            confidence_level = excluded.confidence_level,
            confidence_rationale = excluded.confidence_rationale,
            first_observed = COALESCE(intel_entities.first_observed, excluded.first_observed),
            last_observed = COALESCE(excluded.last_observed, intel_entities.last_observed),
            updated_at = excluded.updated_at",
    )
    .bind(&entity.entity_id)
    .bind(entity.case_id.as_str())
    .bind(&entity.entity_type)
    .bind(&entity.redacted_label)
    .bind(&entity.value_json)
    .bind(&entity.source_platforms_json)
    .bind(&entity.source_locators_json)
    .bind(&entity.public_identifiers_json)
    .bind(&entity.organizations_json)
    .bind(&entity.data_origin)
    .bind(&entity.classification)
    .bind(&entity.confidence_level)
    .bind(&entity.confidence_rationale)
    .bind(entity.first_observed.map(|t| t.to_rfc3339()))
    .bind(entity.last_observed.map(|t| t.to_rfc3339()))
    .bind(entity.created_at.to_rfc3339())
    .bind(entity.updated_at.to_rfc3339())
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entity.upsert"))?;

    for ev_id in &entity.evidence_ids {
        sqlx::query(
            "INSERT OR IGNORE INTO intel_entity_evidence (entity_id, case_id, evidence_id)
             VALUES (?1, ?2, ?3)",
        )
        .bind(&entity.entity_id)
        .bind(entity.case_id.as_str())
        .bind(ev_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(&e, "IntelEntityEvidence", "intel.entity_evidence.link"))?;
    }

    Ok(())
}

async fn upsert_entity_pg(
    conn: &mut PgConnection,
    entity: &PersistedEntityRecord,
) -> StorageResult<()> {
    let existing_case: Option<String> =
        sqlx::query_scalar("SELECT case_id FROM intel_entities WHERE entity_id = $1")
            .bind(&entity.entity_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entity.check_case"))?;

    if let Some(ref ec) = existing_case {
        if ec != entity.case_id.as_str() {
            return Err(StorageError::ConstraintViolation {
                entity: "IntelEntity",
                reason: "cross-case entity_id collision is forbidden",
            });
        }
    }

    sqlx::query(
        "INSERT INTO intel_entities (
            entity_id, case_id, entity_type, redacted_label, value_json,
            source_platforms_json, source_locators_json, public_identifiers_json, organizations_json,
            data_origin, classification, confidence_level, confidence_rationale,
            first_observed, last_observed, created_at, updated_at
        ) VALUES (
            $1, $2, $3, $4, $5::text::jsonb,
            $6::text::jsonb, $7::text::jsonb, $8::text::jsonb, $9::text::jsonb,
            $10, $11, $12, $13,
            $14::text::timestamptz, $15::text::timestamptz, $16::text::timestamptz, $17::text::timestamptz
        )
        ON CONFLICT(entity_id) DO UPDATE SET
            redacted_label = EXCLUDED.redacted_label,
            value_json = EXCLUDED.value_json,
            source_platforms_json = EXCLUDED.source_platforms_json,
            source_locators_json = EXCLUDED.source_locators_json,
            public_identifiers_json = EXCLUDED.public_identifiers_json,
            organizations_json = EXCLUDED.organizations_json,
            data_origin = CASE
                WHEN intel_entities.classification = 'AUTHORIZED_PRIVATE' THEN intel_entities.data_origin
                ELSE EXCLUDED.data_origin
            END,
            classification = CASE
                WHEN intel_entities.classification = 'AUTHORIZED_PRIVATE' OR EXCLUDED.classification = 'AUTHORIZED_PRIVATE'
                    THEN 'AUTHORIZED_PRIVATE'
                ELSE 'PUBLIC_OSINT'
            END,
            confidence_level = EXCLUDED.confidence_level,
            confidence_rationale = EXCLUDED.confidence_rationale,
            first_observed = COALESCE(intel_entities.first_observed, EXCLUDED.first_observed),
            last_observed = COALESCE(EXCLUDED.last_observed, intel_entities.last_observed),
            updated_at = EXCLUDED.updated_at",
    )
    .bind(&entity.entity_id)
    .bind(entity.case_id.as_str())
    .bind(&entity.entity_type)
    .bind(&entity.redacted_label)
    .bind(&entity.value_json)
    .bind(&entity.source_platforms_json)
    .bind(&entity.source_locators_json)
    .bind(&entity.public_identifiers_json)
    .bind(&entity.organizations_json)
    .bind(&entity.data_origin)
    .bind(&entity.classification)
    .bind(&entity.confidence_level)
    .bind(&entity.confidence_rationale)
    .bind(entity.first_observed.map(|t| t.to_rfc3339()))
    .bind(entity.last_observed.map(|t| t.to_rfc3339()))
    .bind(entity.created_at.to_rfc3339())
    .bind(entity.updated_at.to_rfc3339())
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entity.upsert"))?;

    for ev_id in &entity.evidence_ids {
        sqlx::query(
            "INSERT INTO intel_entity_evidence (entity_id, case_id, evidence_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (entity_id, evidence_id) DO NOTHING",
        )
        .bind(&entity.entity_id)
        .bind(entity.case_id.as_str())
        .bind(ev_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(&e, "IntelEntityEvidence", "intel.entity_evidence.link"))?;
    }

    Ok(())
}

async fn upsert_relationship_sqlite(
    conn: &mut SqliteConnection,
    rel: &PersistedRelationshipRecord,
) -> StorageResult<PersistedRelationshipRecord> {
    let existing_case: Option<String> =
        sqlx::query_scalar("SELECT case_id FROM intel_relationships WHERE relationship_id = ?1")
            .bind(&rel.relationship_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.check_case"))?;

    if let Some(ref ec) = existing_case {
        if ec != rel.case_id.as_str() {
            return Err(StorageError::ConstraintViolation {
                entity: "IntelRelationship",
                reason: "cross-case relationship_id collision is forbidden",
            });
        }
    }

    // Never allow incoming upsert to promote SUGGESTED -> ACCEPTED or resurrect REJECTED.
    let initial_state = if rel.review_state == "ACCEPTED" {
        "SUGGESTED"
    } else {
        rel.review_state.as_str()
    };

    sqlx::query(
        "INSERT INTO intel_relationships (
            relationship_id, case_id, relationship_type, source_entity_id, target_entity_id,
            classification, score, confidence_level, confidence_rationale,
            observed_at_json, collection_timestamp, data_origins_json, source_platforms_json,
            source_references_json, signals_json, conflicts_json, has_conflicts,
            explanation, review_state, version, created_at, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8, ?9,
            ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17,
            ?18, ?19, ?20, ?21, ?22
        )
        ON CONFLICT(case_id, relationship_type, source_entity_id, target_entity_id) DO UPDATE SET
            classification = excluded.classification,
            score = excluded.score,
            confidence_level = excluded.confidence_level,
            confidence_rationale = excluded.confidence_rationale,
            observed_at_json = excluded.observed_at_json,
            collection_timestamp = COALESCE(excluded.collection_timestamp, intel_relationships.collection_timestamp),
            data_origins_json = excluded.data_origins_json,
            source_platforms_json = excluded.source_platforms_json,
            source_references_json = excluded.source_references_json,
            signals_json = excluded.signals_json,
            conflicts_json = excluded.conflicts_json,
            has_conflicts = excluded.has_conflicts,
            explanation = excluded.explanation,
            review_state = CASE
                WHEN intel_relationships.review_state = 'REJECTED' THEN 'REJECTED'
                WHEN intel_relationships.review_state = 'ACCEPTED' AND excluded.has_conflicts = 1 THEN 'NEEDS_REVIEW'
                ELSE intel_relationships.review_state
            END,
            version = intel_relationships.version + 1,
            updated_at = excluded.updated_at",
    )
    .bind(&rel.relationship_id)
    .bind(rel.case_id.as_str())
    .bind(&rel.relationship_type)
    .bind(&rel.source_entity_id)
    .bind(&rel.target_entity_id)
    .bind(&rel.classification)
    .bind(rel.score)
    .bind(&rel.confidence_level)
    .bind(&rel.confidence_rationale)
    .bind(&rel.observed_at_json)
    .bind(rel.collection_timestamp.map(|t| t.to_rfc3339()))
    .bind(&rel.data_origins_json)
    .bind(&rel.source_platforms_json)
    .bind(&rel.source_references_json)
    .bind(&rel.signals_json)
    .bind(&rel.conflicts_json)
    .bind(if rel.has_conflicts { 1_i64 } else { 0_i64 })
    .bind(&rel.explanation)
    .bind(initial_state)
    .bind(rel.version.max(1))
    .bind(rel.created_at.to_rfc3339())
    .bind(rel.updated_at.to_rfc3339())
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.upsert"))?;

    let persisted_id: String = sqlx::query_scalar(
        "SELECT relationship_id FROM intel_relationships
         WHERE case_id = ?1 AND relationship_type = ?2 AND source_entity_id = ?3 AND target_entity_id = ?4",
    )
    .bind(rel.case_id.as_str())
    .bind(&rel.relationship_type)
    .bind(&rel.source_entity_id)
    .bind(&rel.target_entity_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.fetch_id"))?;

    for ev_id in &rel.evidence_ids {
        sqlx::query(
            "INSERT OR IGNORE INTO intel_relationship_evidence (relationship_id, case_id, evidence_id)
             VALUES (?1, ?2, ?3)",
        )
        .bind(&persisted_id)
        .bind(rel.case_id.as_str())
        .bind(ev_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(&e, "IntelRelationshipEvidence", "intel.rel_evidence.link"))?;
    }

    get_relationship_sqlite(conn, &rel.case_id, &persisted_id).await
}

async fn upsert_relationship_pg(
    conn: &mut PgConnection,
    rel: &PersistedRelationshipRecord,
) -> StorageResult<PersistedRelationshipRecord> {
    let existing_case: Option<String> =
        sqlx::query_scalar("SELECT case_id FROM intel_relationships WHERE relationship_id = $1")
            .bind(&rel.relationship_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.check_case"))?;

    if let Some(ref ec) = existing_case {
        if ec != rel.case_id.as_str() {
            return Err(StorageError::ConstraintViolation {
                entity: "IntelRelationship",
                reason: "cross-case relationship_id collision is forbidden",
            });
        }
    }

    let initial_state = if rel.review_state == "ACCEPTED" {
        "SUGGESTED"
    } else {
        rel.review_state.as_str()
    };

    sqlx::query(
        "INSERT INTO intel_relationships (
            relationship_id, case_id, relationship_type, source_entity_id, target_entity_id,
            classification, score, confidence_level, confidence_rationale,
            observed_at_json, collection_timestamp, data_origins_json, source_platforms_json,
            source_references_json, signals_json, conflicts_json, has_conflicts,
            explanation, review_state, version, created_at, updated_at
        ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9,
            $10::text::jsonb, $11::text::timestamptz, $12::text::jsonb, $13::text::jsonb,
            $14::text::jsonb, $15::text::jsonb, $16::text::jsonb, $17,
            $18, $19, $20, $21::text::timestamptz, $22::text::timestamptz
        )
        ON CONFLICT(case_id, relationship_type, source_entity_id, target_entity_id) DO UPDATE SET
            classification = EXCLUDED.classification,
            score = EXCLUDED.score,
            confidence_level = EXCLUDED.confidence_level,
            confidence_rationale = EXCLUDED.confidence_rationale,
            observed_at_json = EXCLUDED.observed_at_json,
            collection_timestamp = COALESCE(EXCLUDED.collection_timestamp, intel_relationships.collection_timestamp),
            data_origins_json = EXCLUDED.data_origins_json,
            source_platforms_json = EXCLUDED.source_platforms_json,
            source_references_json = EXCLUDED.source_references_json,
            signals_json = EXCLUDED.signals_json,
            conflicts_json = EXCLUDED.conflicts_json,
            has_conflicts = EXCLUDED.has_conflicts,
            explanation = EXCLUDED.explanation,
            review_state = CASE
                WHEN intel_relationships.review_state = 'REJECTED' THEN 'REJECTED'
                WHEN intel_relationships.review_state = 'ACCEPTED' AND EXCLUDED.has_conflicts = TRUE THEN 'NEEDS_REVIEW'
                ELSE intel_relationships.review_state
            END,
            version = intel_relationships.version + 1,
            updated_at = EXCLUDED.updated_at",
    )
    .bind(&rel.relationship_id)
    .bind(rel.case_id.as_str())
    .bind(&rel.relationship_type)
    .bind(&rel.source_entity_id)
    .bind(&rel.target_entity_id)
    .bind(&rel.classification)
    .bind(rel.score)
    .bind(&rel.confidence_level)
    .bind(&rel.confidence_rationale)
    .bind(&rel.observed_at_json)
    .bind(rel.collection_timestamp.map(|t| t.to_rfc3339()))
    .bind(&rel.data_origins_json)
    .bind(&rel.source_platforms_json)
    .bind(&rel.source_references_json)
    .bind(&rel.signals_json)
    .bind(&rel.conflicts_json)
    .bind(rel.has_conflicts)
    .bind(&rel.explanation)
    .bind(initial_state)
    .bind(rel.version.max(1))
    .bind(rel.created_at.to_rfc3339())
    .bind(rel.updated_at.to_rfc3339())
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.upsert"))?;

    let persisted_id: String = sqlx::query_scalar(
        "SELECT relationship_id FROM intel_relationships
         WHERE case_id = $1 AND relationship_type = $2 AND source_entity_id = $3 AND target_entity_id = $4",
    )
    .bind(rel.case_id.as_str())
    .bind(&rel.relationship_type)
    .bind(&rel.source_entity_id)
    .bind(&rel.target_entity_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.fetch_id"))?;

    for ev_id in &rel.evidence_ids {
        sqlx::query(
            "INSERT INTO intel_relationship_evidence (relationship_id, case_id, evidence_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (relationship_id, evidence_id) DO NOTHING",
        )
        .bind(&persisted_id)
        .bind(rel.case_id.as_str())
        .bind(ev_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(&e, "IntelRelationshipEvidence", "intel.rel_evidence.link"))?;
    }

    get_relationship_pg(conn, &rel.case_id, &persisted_id).await
}

async fn insert_history_sqlite(
    conn: &mut SqliteConnection,
    entry: &PersistedCorrelationHistoryRecord,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT OR IGNORE INTO intel_correlation_history (
            history_id, case_id, relationship_id, assessed_at, score, classification,
            independent_evidence_count, signals_json, conflicts_json, note
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(&entry.history_id)
    .bind(entry.case_id.as_str())
    .bind(&entry.relationship_id)
    .bind(entry.assessed_at.to_rfc3339())
    .bind(entry.score)
    .bind(&entry.classification)
    .bind(entry.independent_evidence_count)
    .bind(&entry.signals_json)
    .bind(&entry.conflicts_json)
    .bind(&entry.note)
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "CorrelationHistory", "intel.history.insert"))?;
    Ok(())
}

async fn insert_history_pg(
    conn: &mut PgConnection,
    entry: &PersistedCorrelationHistoryRecord,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO intel_correlation_history (
            history_id, case_id, relationship_id, assessed_at, score, classification,
            independent_evidence_count, signals_json, conflicts_json, note
        ) VALUES (
            $1, $2, $3, $4::text::timestamptz, $5, $6,
            $7, $8::text::jsonb, $9::text::jsonb, $10
        )
        ON CONFLICT (history_id) DO NOTHING",
    )
    .bind(&entry.history_id)
    .bind(entry.case_id.as_str())
    .bind(&entry.relationship_id)
    .bind(entry.assessed_at.to_rfc3339())
    .bind(entry.score)
    .bind(&entry.classification)
    .bind(entry.independent_evidence_count)
    .bind(&entry.signals_json)
    .bind(&entry.conflicts_json)
    .bind(&entry.note)
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "CorrelationHistory", "intel.history.insert"))?;
    Ok(())
}

async fn apply_decision_sqlite(
    conn: &mut SqliteConnection,
    decision: &PersistedRelationshipDecisionRecord,
    expected_version: i64,
) -> StorageResult<PersistedRelationshipRecord> {
    let existing_state: Option<String> = sqlx::query_scalar(
        "SELECT review_state FROM intel_relationships WHERE relationship_id = ?1 AND case_id = ?2",
    )
    .bind(&decision.relationship_id)
    .bind(decision.case_id.as_str())
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.decision.check"))?;

    let Some(actual_prev) = existing_state else {
        return Err(StorageError::RecordNotFound {
            entity: "IntelRelationship",
        });
    };

    let res = sqlx::query(
        "UPDATE intel_relationships
         SET review_state = ?1, version = version + 1, updated_at = ?2
         WHERE relationship_id = ?3 AND case_id = ?4 AND version = ?5",
    )
    .bind(&decision.new_state)
    .bind(decision.decided_at.to_rfc3339())
    .bind(&decision.relationship_id)
    .bind(decision.case_id.as_str())
    .bind(expected_version)
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.decision.update"))?;

    if res.rows_affected() != 1 {
        return Err(StorageError::VersionConflict {
            entity: "IntelRelationship",
        });
    }

    sqlx::query(
        "INSERT INTO intel_relationship_decisions (
            decision_id, case_id, relationship_id, previous_state, new_state,
            investigator_id, decided_at, reason
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(&decision.decision_id)
    .bind(decision.case_id.as_str())
    .bind(&decision.relationship_id)
    .bind(&actual_prev)
    .bind(&decision.new_state)
    .bind(decision.investigator_id.as_str())
    .bind(decision.decided_at.to_rfc3339())
    .bind(decision.reason.trim())
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "RelationshipDecision", "intel.decision.insert"))?;

    get_relationship_sqlite(conn, &decision.case_id, &decision.relationship_id).await
}

async fn apply_decision_pg(
    conn: &mut PgConnection,
    decision: &PersistedRelationshipDecisionRecord,
    expected_version: i64,
) -> StorageResult<PersistedRelationshipRecord> {
    let existing_state: Option<String> = sqlx::query_scalar(
        "SELECT review_state FROM intel_relationships WHERE relationship_id = $1 AND case_id = $2",
    )
    .bind(&decision.relationship_id)
    .bind(decision.case_id.as_str())
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.decision.check"))?;

    let Some(actual_prev) = existing_state else {
        return Err(StorageError::RecordNotFound {
            entity: "IntelRelationship",
        });
    };

    let res = sqlx::query(
        "UPDATE intel_relationships
         SET review_state = $1, version = version + 1, updated_at = $2::text::timestamptz
         WHERE relationship_id = $3 AND case_id = $4 AND version = $5",
    )
    .bind(&decision.new_state)
    .bind(decision.decided_at.to_rfc3339())
    .bind(&decision.relationship_id)
    .bind(decision.case_id.as_str())
    .bind(expected_version)
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.decision.update"))?;

    if res.rows_affected() != 1 {
        return Err(StorageError::VersionConflict {
            entity: "IntelRelationship",
        });
    }

    sqlx::query(
        "INSERT INTO intel_relationship_decisions (
            decision_id, case_id, relationship_id, previous_state, new_state,
            investigator_id, decided_at, reason
        ) VALUES ($1, $2, $3, $4, $5, $6, $7::text::timestamptz, $8)",
    )
    .bind(&decision.decision_id)
    .bind(decision.case_id.as_str())
    .bind(&decision.relationship_id)
    .bind(&actual_prev)
    .bind(&decision.new_state)
    .bind(decision.investigator_id.as_str())
    .bind(decision.decided_at.to_rfc3339())
    .bind(decision.reason.trim())
    .execute(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "RelationshipDecision", "intel.decision.insert"))?;

    get_relationship_pg(conn, &decision.case_id, &decision.relationship_id).await
}

async fn get_entity_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    entity_id: &str,
) -> StorageResult<PersistedEntityRecord> {
    let row = sqlx::query(
        "SELECT entity_id, case_id, entity_type, redacted_label, value_json,
                source_platforms_json, source_locators_json, public_identifiers_json, organizations_json,
                data_origin, classification, confidence_level, confidence_rationale,
                first_observed, last_observed, created_at, updated_at
         FROM intel_entities WHERE case_id = ?1 AND entity_id = ?2",
    )
    .bind(case_id.as_str())
    .bind(entity_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entity.get"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "IntelEntity",
    })?;

    let mut rec = map_entity_row(&row)?;
    rec.evidence_ids = fetch_entity_evidence_sqlite(conn, case_id, &rec.entity_id).await?;
    Ok(rec)
}

async fn get_entity_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    entity_id: &str,
) -> StorageResult<PersistedEntityRecord> {
    let row = sqlx::query(
        "SELECT entity_id, case_id, entity_type, redacted_label, value_json::text AS value_json,
                source_platforms_json::text AS source_platforms_json,
                source_locators_json::text AS source_locators_json,
                public_identifiers_json::text AS public_identifiers_json,
                organizations_json::text AS organizations_json,
                data_origin, classification, confidence_level, confidence_rationale,
                CASE WHEN first_observed IS NULL THEN NULL ELSE to_char(first_observed AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') END AS first_observed,
                CASE WHEN last_observed IS NULL THEN NULL ELSE to_char(last_observed AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') END AS last_observed,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at
         FROM intel_entities WHERE case_id = $1 AND entity_id = $2",
    )
    .bind(case_id.as_str())
    .bind(entity_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entity.get"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "IntelEntity",
    })?;

    let mut rec = map_entity_row(&row)?;
    rec.evidence_ids = fetch_entity_evidence_pg(conn, case_id, &rec.entity_id).await?;
    Ok(rec)
}

async fn list_entities_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    entity_type: Option<&str>,
    limit: i64,
    offset: i64,
) -> StorageResult<Vec<PersistedEntityRecord>> {
    let rows = sqlx::query(
        "SELECT entity_id, case_id, entity_type, redacted_label, value_json,
                source_platforms_json, source_locators_json, public_identifiers_json, organizations_json,
                data_origin, classification, confidence_level, confidence_rationale,
                first_observed, last_observed, created_at, updated_at
         FROM intel_entities
         WHERE case_id = ?1 AND (?2 IS NULL OR entity_type = ?2)
         ORDER BY created_at ASC, entity_id ASC
         LIMIT ?3 OFFSET ?4",
    )
    .bind(case_id.as_str())
    .bind(entity_type)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entities.list"))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut rec = map_entity_row(row)?;
        rec.evidence_ids = fetch_entity_evidence_sqlite(conn, case_id, &rec.entity_id).await?;
        out.push(rec);
    }
    Ok(out)
}

async fn list_entities_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    entity_type: Option<&str>,
    limit: i64,
    offset: i64,
) -> StorageResult<Vec<PersistedEntityRecord>> {
    let rows = sqlx::query(
        "SELECT entity_id, case_id, entity_type, redacted_label, value_json::text AS value_json,
                source_platforms_json::text AS source_platforms_json,
                source_locators_json::text AS source_locators_json,
                public_identifiers_json::text AS public_identifiers_json,
                organizations_json::text AS organizations_json,
                data_origin, classification, confidence_level, confidence_rationale,
                CASE WHEN first_observed IS NULL THEN NULL ELSE to_char(first_observed AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') END AS first_observed,
                CASE WHEN last_observed IS NULL THEN NULL ELSE to_char(last_observed AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') END AS last_observed,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at
         FROM intel_entities
         WHERE case_id = $1 AND ($2::text IS NULL OR entity_type = $2)
         ORDER BY created_at ASC, entity_id ASC
         LIMIT $3 OFFSET $4",
    )
    .bind(case_id.as_str())
    .bind(entity_type)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntity", "intel.entities.list"))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut rec = map_entity_row(row)?;
        rec.evidence_ids = fetch_entity_evidence_pg(conn, case_id, &rec.entity_id).await?;
        out.push(rec);
    }
    Ok(out)
}

async fn get_relationship_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    relationship_id: &str,
) -> StorageResult<PersistedRelationshipRecord> {
    let row = sqlx::query(
        "SELECT relationship_id, case_id, relationship_type, source_entity_id, target_entity_id,
                classification, score, confidence_level, confidence_rationale,
                observed_at_json, collection_timestamp, data_origins_json, source_platforms_json,
                source_references_json, signals_json, conflicts_json, has_conflicts,
                explanation, review_state, version, created_at, updated_at
         FROM intel_relationships WHERE case_id = ?1 AND relationship_id = ?2",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.get"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "IntelRelationship",
    })?;

    let mut rec = map_relationship_row_sqlite(&row)?;
    rec.evidence_ids = fetch_rel_evidence_sqlite(conn, case_id, &rec.relationship_id).await?;
    Ok(rec)
}

async fn get_relationship_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    relationship_id: &str,
) -> StorageResult<PersistedRelationshipRecord> {
    let row = sqlx::query(
        "SELECT relationship_id, case_id, relationship_type, source_entity_id, target_entity_id,
                classification, score, confidence_level, confidence_rationale,
                observed_at_json::text AS observed_at_json,
                CASE WHEN collection_timestamp IS NULL THEN NULL ELSE to_char(collection_timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') END AS collection_timestamp,
                data_origins_json::text AS data_origins_json,
                source_platforms_json::text AS source_platforms_json,
                source_references_json::text AS source_references_json,
                signals_json::text AS signals_json,
                conflicts_json::text AS conflicts_json,
                has_conflicts, explanation, review_state, version,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at
         FROM intel_relationships WHERE case_id = $1 AND relationship_id = $2",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.get"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "IntelRelationship",
    })?;

    let mut rec = map_relationship_row_pg(&row)?;
    rec.evidence_ids = fetch_rel_evidence_pg(conn, case_id, &rec.relationship_id).await?;
    Ok(rec)
}

async fn list_relationships_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    filter: &IntelRelationshipFilter,
) -> StorageResult<Vec<PersistedRelationshipRecord>> {
    let (limit, offset) = filter.normalized_bounds();
    let rows = sqlx::query(
        "SELECT relationship_id, case_id, relationship_type, source_entity_id, target_entity_id,
                classification, score, confidence_level, confidence_rationale,
                observed_at_json, collection_timestamp, data_origins_json, source_platforms_json,
                source_references_json, signals_json, conflicts_json, has_conflicts,
                explanation, review_state, version, created_at, updated_at
         FROM intel_relationships
         WHERE case_id = ?1
           AND (?2 IS NULL OR review_state = ?2)
           AND (?3 IS NULL OR classification = ?3)
           AND (?4 = 0 OR has_conflicts = 1)
           AND (?5 IS NULL OR source_entity_id = ?5 OR target_entity_id = ?5)
         ORDER BY score DESC, relationship_id ASC
         LIMIT ?6 OFFSET ?7",
    )
    .bind(case_id.as_str())
    .bind(filter.review_state.as_deref())
    .bind(filter.classification.as_deref())
    .bind(if filter.has_conflicts_only {
        1_i64
    } else {
        0_i64
    })
    .bind(filter.entity_id.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.list"))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut rec = map_relationship_row_sqlite(row)?;
        rec.evidence_ids = fetch_rel_evidence_sqlite(conn, case_id, &rec.relationship_id).await?;
        out.push(rec);
    }
    Ok(out)
}

async fn list_relationships_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    filter: &IntelRelationshipFilter,
) -> StorageResult<Vec<PersistedRelationshipRecord>> {
    let (limit, offset) = filter.normalized_bounds();
    let rows = sqlx::query(
        "SELECT relationship_id, case_id, relationship_type, source_entity_id, target_entity_id,
                classification, score, confidence_level, confidence_rationale,
                observed_at_json::text AS observed_at_json,
                CASE WHEN collection_timestamp IS NULL THEN NULL ELSE to_char(collection_timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') END AS collection_timestamp,
                data_origins_json::text AS data_origins_json,
                source_platforms_json::text AS source_platforms_json,
                source_references_json::text AS source_references_json,
                signals_json::text AS signals_json,
                conflicts_json::text AS conflicts_json,
                has_conflicts, explanation, review_state, version,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at
         FROM intel_relationships
         WHERE case_id = $1
           AND ($2::text IS NULL OR review_state = $2)
           AND ($3::text IS NULL OR classification = $3)
           AND ($4 = FALSE OR has_conflicts = TRUE)
           AND ($5::text IS NULL OR source_entity_id = $5 OR target_entity_id = $5)
         ORDER BY score DESC, relationship_id ASC
         LIMIT $6 OFFSET $7",
    )
    .bind(case_id.as_str())
    .bind(filter.review_state.as_deref())
    .bind(filter.classification.as_deref())
    .bind(filter.has_conflicts_only)
    .bind(filter.entity_id.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationship", "intel.rel.list"))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut rec = map_relationship_row_pg(row)?;
        rec.evidence_ids = fetch_rel_evidence_pg(conn, case_id, &rec.relationship_id).await?;
        out.push(rec);
    }
    Ok(out)
}

async fn list_decisions_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    relationship_id: &str,
) -> StorageResult<Vec<PersistedRelationshipDecisionRecord>> {
    let rows = sqlx::query(
        "SELECT decision_id, case_id, relationship_id, previous_state, new_state,
                investigator_id, decided_at, reason
         FROM intel_relationship_decisions
         WHERE case_id = ?1 AND relationship_id = ?2
         ORDER BY decided_at ASC, decision_id ASC",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "RelationshipDecision", "intel.decisions.list"))?;

    rows.iter().map(map_decision_row).collect()
}

async fn list_decisions_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    relationship_id: &str,
) -> StorageResult<Vec<PersistedRelationshipDecisionRecord>> {
    let rows = sqlx::query(
        "SELECT decision_id, case_id, relationship_id, previous_state, new_state,
                investigator_id,
                to_char(decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS decided_at,
                reason
         FROM intel_relationship_decisions
         WHERE case_id = $1 AND relationship_id = $2
         ORDER BY decided_at ASC, decision_id ASC",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "RelationshipDecision", "intel.decisions.list"))?;

    rows.iter().map(map_decision_row).collect()
}

async fn list_history_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    relationship_id: &str,
    limit: i64,
) -> StorageResult<Vec<PersistedCorrelationHistoryRecord>> {
    let rows = sqlx::query(
        "SELECT history_id, case_id, relationship_id, assessed_at, score, classification,
                independent_evidence_count, signals_json, conflicts_json, note
         FROM intel_correlation_history
         WHERE case_id = ?1 AND relationship_id = ?2
         ORDER BY assessed_at DESC, history_id DESC
         LIMIT ?3",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "CorrelationHistory", "intel.history.list"))?;

    rows.iter().map(map_history_row).collect()
}

async fn list_history_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    relationship_id: &str,
    limit: i64,
) -> StorageResult<Vec<PersistedCorrelationHistoryRecord>> {
    let rows = sqlx::query(
        "SELECT history_id, case_id, relationship_id,
                to_char(assessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS assessed_at,
                score, classification, independent_evidence_count,
                signals_json::text AS signals_json,
                conflicts_json::text AS conflicts_json,
                note
         FROM intel_correlation_history
         WHERE case_id = $1 AND relationship_id = $2
         ORDER BY assessed_at DESC, history_id DESC
         LIMIT $3",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "CorrelationHistory", "intel.history.list"))?;

    rows.iter().map(map_history_row).collect()
}

async fn fetch_entity_evidence_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    entity_id: &str,
) -> StorageResult<Vec<EvidenceId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT evidence_id FROM intel_entity_evidence WHERE case_id = ?1 AND entity_id = ?2 ORDER BY evidence_id ASC",
    )
    .bind(case_id.as_str())
    .bind(entity_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntityEvidence", "intel.entity_evidence.list"))?;
    parse_evidence_ids(ids)
}

async fn fetch_entity_evidence_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    entity_id: &str,
) -> StorageResult<Vec<EvidenceId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT evidence_id FROM intel_entity_evidence WHERE case_id = $1 AND entity_id = $2 ORDER BY evidence_id ASC",
    )
    .bind(case_id.as_str())
    .bind(entity_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelEntityEvidence", "intel.entity_evidence.list"))?;
    parse_evidence_ids(ids)
}

async fn fetch_rel_evidence_sqlite(
    conn: &mut SqliteConnection,
    case_id: &CaseId,
    relationship_id: &str,
) -> StorageResult<Vec<EvidenceId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT evidence_id FROM intel_relationship_evidence WHERE case_id = ?1 AND relationship_id = ?2 ORDER BY evidence_id ASC",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationshipEvidence", "intel.rel_evidence.list"))?;
    parse_evidence_ids(ids)
}

async fn fetch_rel_evidence_pg(
    conn: &mut PgConnection,
    case_id: &CaseId,
    relationship_id: &str,
) -> StorageResult<Vec<EvidenceId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT evidence_id FROM intel_relationship_evidence WHERE case_id = $1 AND relationship_id = $2 ORDER BY evidence_id ASC",
    )
    .bind(case_id.as_str())
    .bind(relationship_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| map_sqlx_error(&e, "IntelRelationshipEvidence", "intel.rel_evidence.list"))?;
    parse_evidence_ids(ids)
}

fn parse_evidence_ids(raw: Vec<String>) -> StorageResult<Vec<EvidenceId>> {
    raw.into_iter()
        .map(|s| {
            EvidenceId::new(s).map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceId",
                field: "evidence_id",
                reason: "persisted evidence_id failed validation",
            })
        })
        .collect()
}

fn col_str<R: Row>(row: &R, entity: &'static str, field: &'static str) -> StorageResult<String>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    row.try_get(field)
        .map_err(|_| StorageError::MappingFailure {
            entity,
            field,
            reason: "missing or invalid text column",
        })
}

fn col_opt_ts<R: Row>(
    row: &R,
    entity: &'static str,
    field: &'static str,
) -> StorageResult<Option<Timestamp>>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let raw: Option<String> = row
        .try_get(field)
        .map_err(|_| StorageError::MappingFailure {
            entity,
            field,
            reason: "missing or invalid nullable timestamp column",
        })?;
    raw.map(|s| parse_timestamp(&s, entity, field)).transpose()
}

fn map_entity_row<R: Row>(row: &R) -> StorageResult<PersistedEntityRecord>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let case_id = CaseId::new(col_str(row, "IntelEntity", "case_id")?).map_err(|_| {
        StorageError::MappingFailure {
            entity: "IntelEntity",
            field: "case_id",
            reason: "invalid case_id",
        }
    })?;
    Ok(PersistedEntityRecord {
        entity_id: col_str(row, "IntelEntity", "entity_id")?,
        case_id,
        entity_type: col_str(row, "IntelEntity", "entity_type")?,
        redacted_label: col_str(row, "IntelEntity", "redacted_label")?,
        value_json: col_str(row, "IntelEntity", "value_json")?,
        source_platforms_json: col_str(row, "IntelEntity", "source_platforms_json")?,
        source_locators_json: col_str(row, "IntelEntity", "source_locators_json")?,
        public_identifiers_json: col_str(row, "IntelEntity", "public_identifiers_json")?,
        organizations_json: col_str(row, "IntelEntity", "organizations_json")?,
        data_origin: col_str(row, "IntelEntity", "data_origin")?,
        classification: col_str(row, "IntelEntity", "classification")?,
        confidence_level: col_str(row, "IntelEntity", "confidence_level")?,
        confidence_rationale: col_str(row, "IntelEntity", "confidence_rationale")?,
        first_observed: col_opt_ts(row, "IntelEntity", "first_observed")?,
        last_observed: col_opt_ts(row, "IntelEntity", "last_observed")?,
        created_at: parse_timestamp(
            &col_str(row, "IntelEntity", "created_at")?,
            "IntelEntity",
            "created_at",
        )?,
        updated_at: parse_timestamp(
            &col_str(row, "IntelEntity", "updated_at")?,
            "IntelEntity",
            "updated_at",
        )?,
        evidence_ids: Vec::new(),
    })
}

fn map_relationship_row_sqlite(
    row: &sqlx::sqlite::SqliteRow,
) -> StorageResult<PersistedRelationshipRecord> {
    let has_c: i64 = row
        .try_get("has_conflicts")
        .map_err(|_| StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "has_conflicts",
            reason: "invalid integer flag",
        })?;
    map_relationship_common(row, has_c != 0)
}

fn map_relationship_row_pg(
    row: &sqlx::postgres::PgRow,
) -> StorageResult<PersistedRelationshipRecord> {
    let has_c: bool = row
        .try_get("has_conflicts")
        .map_err(|_| StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "has_conflicts",
            reason: "invalid boolean flag",
        })?;
    map_relationship_common(row, has_c)
}

fn map_relationship_common<R: Row>(
    row: &R,
    has_conflicts: bool,
) -> StorageResult<PersistedRelationshipRecord>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> i32: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let case_id = CaseId::new(col_str(row, "IntelRelationship", "case_id")?).map_err(|_| {
        StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "case_id",
            reason: "invalid case_id",
        }
    })?;
    let score: i32 = row
        .try_get("score")
        .map_err(|_| StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "score",
            reason: "invalid score",
        })?;
    let version: i64 = row
        .try_get("version")
        .map_err(|_| StorageError::MappingFailure {
            entity: "IntelRelationship",
            field: "version",
            reason: "invalid version",
        })?;

    Ok(PersistedRelationshipRecord {
        relationship_id: col_str(row, "IntelRelationship", "relationship_id")?,
        case_id,
        relationship_type: col_str(row, "IntelRelationship", "relationship_type")?,
        source_entity_id: col_str(row, "IntelRelationship", "source_entity_id")?,
        target_entity_id: col_str(row, "IntelRelationship", "target_entity_id")?,
        classification: col_str(row, "IntelRelationship", "classification")?,
        score,
        confidence_level: col_str(row, "IntelRelationship", "confidence_level")?,
        confidence_rationale: col_str(row, "IntelRelationship", "confidence_rationale")?,
        observed_at_json: col_str(row, "IntelRelationship", "observed_at_json")?,
        collection_timestamp: col_opt_ts(row, "IntelRelationship", "collection_timestamp")?,
        data_origins_json: col_str(row, "IntelRelationship", "data_origins_json")?,
        source_platforms_json: col_str(row, "IntelRelationship", "source_platforms_json")?,
        source_references_json: col_str(row, "IntelRelationship", "source_references_json")?,
        signals_json: col_str(row, "IntelRelationship", "signals_json")?,
        conflicts_json: col_str(row, "IntelRelationship", "conflicts_json")?,
        has_conflicts,
        explanation: col_str(row, "IntelRelationship", "explanation")?,
        review_state: col_str(row, "IntelRelationship", "review_state")?,
        version,
        created_at: parse_timestamp(
            &col_str(row, "IntelRelationship", "created_at")?,
            "IntelRelationship",
            "created_at",
        )?,
        updated_at: parse_timestamp(
            &col_str(row, "IntelRelationship", "updated_at")?,
            "IntelRelationship",
            "updated_at",
        )?,
        evidence_ids: Vec::new(),
    })
}

fn map_decision_row<R: Row>(row: &R) -> StorageResult<PersistedRelationshipDecisionRecord>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let case_id = CaseId::new(col_str(row, "RelationshipDecision", "case_id")?).map_err(|_| {
        StorageError::MappingFailure {
            entity: "RelationshipDecision",
            field: "case_id",
            reason: "invalid case_id",
        }
    })?;
    let investigator_id =
        InvestigatorId::new(col_str(row, "RelationshipDecision", "investigator_id")?).map_err(
            |_| StorageError::MappingFailure {
                entity: "RelationshipDecision",
                field: "investigator_id",
                reason: "invalid investigator_id",
            },
        )?;
    Ok(PersistedRelationshipDecisionRecord {
        decision_id: col_str(row, "RelationshipDecision", "decision_id")?,
        case_id,
        relationship_id: col_str(row, "RelationshipDecision", "relationship_id")?,
        previous_state: col_str(row, "RelationshipDecision", "previous_state")?,
        new_state: col_str(row, "RelationshipDecision", "new_state")?,
        investigator_id,
        decided_at: parse_timestamp(
            &col_str(row, "RelationshipDecision", "decided_at")?,
            "RelationshipDecision",
            "decided_at",
        )?,
        reason: col_str(row, "RelationshipDecision", "reason")?,
    })
}

fn map_history_row<R: Row>(row: &R) -> StorageResult<PersistedCorrelationHistoryRecord>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> i32: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let case_id = CaseId::new(col_str(row, "CorrelationHistory", "case_id")?).map_err(|_| {
        StorageError::MappingFailure {
            entity: "CorrelationHistory",
            field: "case_id",
            reason: "invalid case_id",
        }
    })?;
    let score: i32 = row
        .try_get("score")
        .map_err(|_| StorageError::MappingFailure {
            entity: "CorrelationHistory",
            field: "score",
            reason: "invalid score",
        })?;
    let independent_evidence_count: i64 =
        row.try_get("independent_evidence_count")
            .map_err(|_| StorageError::MappingFailure {
                entity: "CorrelationHistory",
                field: "independent_evidence_count",
                reason: "invalid independent_evidence_count",
            })?;
    Ok(PersistedCorrelationHistoryRecord {
        history_id: col_str(row, "CorrelationHistory", "history_id")?,
        case_id,
        relationship_id: col_str(row, "CorrelationHistory", "relationship_id")?,
        assessed_at: parse_timestamp(
            &col_str(row, "CorrelationHistory", "assessed_at")?,
            "CorrelationHistory",
            "assessed_at",
        )?,
        score,
        classification: col_str(row, "CorrelationHistory", "classification")?,
        independent_evidence_count,
        signals_json: col_str(row, "CorrelationHistory", "signals_json")?,
        conflicts_json: col_str(row, "CorrelationHistory", "conflicts_json")?,
        note: col_str(row, "CorrelationHistory", "note")?,
    })
}

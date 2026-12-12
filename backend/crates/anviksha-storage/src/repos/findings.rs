//! Persistence repositories for evidence metadata and [`Finding`] records.

use anviksha_core::{
    CaseId, CollectionMetadata, ConfidenceAssessment, DataOrigin, EvidenceCaptureState, EvidenceId,
    EvidenceReference, Finding, FindingId, FindingSpec, InvestigationId, InvestigatorId,
    Sha256Digest, SourceId, SourceReference, Timestamp,
};
use sqlx::{PgExecutor, Row, SqliteExecutor};

use crate::codec::{
    data_origin_str, decode_payload_json, decode_source_timestamp, encode_payload_json,
    encode_source_timestamp, finding_type_str, locator_kind_str, parse_confidence_level,
    parse_data_origin, parse_finding_status, parse_finding_type, parse_locator,
    parse_severity_level, parse_timestamp,
};
use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Database record storing evidence reference metadata (never raw file bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceMetadataRecord {
    pub case_id: CaseId,
    pub evidence: EvidenceReference,
    pub data_origin: DataOrigin,
    pub created_at: Timestamp,
}

/// Repository for evidence metadata rows (`evidence_metadata`).
pub struct EvidenceMetadataRepository;

impl EvidenceMetadataRepository {
    /// Inserts evidence metadata without storing raw evidence payloads.
    pub async fn create<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        record: &EvidenceMetadataRecord,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => create_evidence_sqlite(p, record).await,
                PoolInner::Postgres(p) => create_evidence_pg(p, record).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => create_evidence_sqlite(&mut **t, record).await,
                TxInner::Postgres(t) => create_evidence_pg(&mut **t, record).await,
            },
        }
    }

    /// Retrieves evidence metadata by ID.
    pub async fn get_by_id<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &EvidenceId,
    ) -> StorageResult<EvidenceMetadataRecord> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => get_evidence_sqlite(p, id).await,
                PoolInner::Postgres(p) => get_evidence_pg(p, id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => get_evidence_sqlite(&mut **t, id).await,
                TxInner::Postgres(t) => get_evidence_pg(&mut **t, id).await,
            },
        }
    }
}

/// Repository for evidentiary [`Finding`] records.
pub struct FindingRepository;

impl FindingRepository {
    /// Persists a `Finding`. Requires referenced case, investigation, investigator,
    /// and evidence metadata rows to already exist (enforced via foreign keys).
    pub async fn create<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        finding: &Finding,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => create_finding_sqlite(p, finding).await,
                PoolInner::Postgres(p) => create_finding_pg(p, finding).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => create_finding_sqlite(&mut **t, finding).await,
                TxInner::Postgres(t) => create_finding_pg(&mut **t, finding).await,
            },
        }
    }

    /// Retrieves a finding with its linked evidence metadata by ID.
    pub async fn get_by_id<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &FindingId,
    ) -> StorageResult<Finding> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => get_finding_sqlite(p, id).await,
                PoolInner::Postgres(p) => get_finding_pg(p, id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => get_finding_sqlite(&mut **t, id).await,
                TxInner::Postgres(t) => get_finding_pg(&mut **t, id).await,
            },
        }
    }

    /// Lists findings strictly scoped to a single case.
    pub async fn list_by_case<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
    ) -> StorageResult<Vec<Finding>> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => list_by_case_sqlite(p, case_id).await,
                PoolInner::Postgres(p) => list_by_case_pg(p, case_id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => list_by_case_sqlite(&mut **t, case_id).await,
                TxInner::Postgres(t) => list_by_case_pg(&mut **t, case_id).await,
            },
        }
    }

    /// Lists findings scoped to a single investigation execution job.
    pub async fn list_by_investigation<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        investigation_id: &InvestigationId,
    ) -> StorageResult<Vec<Finding>> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => list_by_inv_sqlite(p, investigation_id).await,
                PoolInner::Postgres(p) => list_by_inv_pg(p, investigation_id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => list_by_inv_sqlite(&mut **t, investigation_id).await,
                TxInner::Postgres(t) => list_by_inv_pg(&mut **t, investigation_id).await,
            },
        }
    }
}

struct EncodedEvidence<'a> {
    capture_state: &'static str,
    sha256_hex: Option<&'a str>,
    byte_len: Option<i64>,
    media_type: Option<&'a str>,
    no_payload_reason: Option<&'a str>,
    parent_id: Option<&'a str>,
}

fn encode_evidence(ev: &EvidenceReference) -> StorageResult<EncodedEvidence<'_>> {
    match ev.capture_state() {
        EvidenceCaptureState::Captured {
            sha256,
            byte_len,
            media_type,
        } => {
            let signed_len =
                i64::try_from(*byte_len).map_err(|_| StorageError::MappingFailure {
                    entity: "EvidenceReference",
                    field: "byte_len",
                    reason: "byte_len exceeds signed 64-bit SQL integer limit",
                })?;
            Ok(EncodedEvidence {
                capture_state: "CAPTURED",
                sha256_hex: Some(sha256.as_str()),
                byte_len: Some(signed_len),
                media_type: media_type.as_deref(),
                no_payload_reason: None,
                parent_id: ev.parent_evidence_id().map(|id| id.as_str()),
            })
        }
        EvidenceCaptureState::NoPayloadCaptured { reason } => Ok(EncodedEvidence {
            capture_state: "NO_PAYLOAD",
            sha256_hex: None,
            byte_len: None,
            media_type: None,
            no_payload_reason: Some(reason.as_str()),
            parent_id: ev.parent_evidence_id().map(|id| id.as_str()),
        }),
    }
}

async fn create_evidence_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    rec: &EvidenceMetadataRecord,
) -> StorageResult<()> {
    let enc = encode_evidence(&rec.evidence)?;
    let result = sqlx::query(
        "INSERT INTO evidence_metadata
         (id, case_id, capture_state, sha256_hex, byte_len, media_type, no_payload_reason,
          parent_evidence_id, data_origin, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(rec.evidence.evidence_id().as_str())
    .bind(rec.case_id.as_str())
    .bind(enc.capture_state)
    .bind(enc.sha256_hex)
    .bind(enc.byte_len)
    .bind(enc.media_type)
    .bind(enc.no_payload_reason)
    .bind(enc.parent_id)
    .bind(data_origin_str(rec.data_origin))
    .bind(rec.created_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "EvidenceMetadataRecord", "evidence_metadata.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "evidence_metadata.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn create_evidence_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    rec: &EvidenceMetadataRecord,
) -> StorageResult<()> {
    let enc = encode_evidence(&rec.evidence)?;
    let result = sqlx::query(
        "INSERT INTO evidence_metadata
         (id, case_id, capture_state, sha256_hex, byte_len, media_type, no_payload_reason,
          parent_evidence_id, data_origin, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::timestamptz)",
    )
    .bind(rec.evidence.evidence_id().as_str())
    .bind(rec.case_id.as_str())
    .bind(enc.capture_state)
    .bind(enc.sha256_hex)
    .bind(enc.byte_len)
    .bind(enc.media_type)
    .bind(enc.no_payload_reason)
    .bind(enc.parent_id)
    .bind(data_origin_str(rec.data_origin))
    .bind(rec.created_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "EvidenceMetadataRecord", "evidence_metadata.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "evidence_metadata.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn get_evidence_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &EvidenceId,
) -> StorageResult<EvidenceMetadataRecord> {
    let row = sqlx::query(
        "SELECT id, case_id, capture_state, sha256_hex, byte_len, media_type,
                no_payload_reason, parent_evidence_id, data_origin, created_at
         FROM evidence_metadata WHERE id = ?1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "EvidenceMetadataRecord", "evidence_metadata.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "EvidenceMetadataRecord",
    })?;

    map_evidence_row(&row)
}

async fn get_evidence_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &EvidenceId,
) -> StorageResult<EvidenceMetadataRecord> {
    let row = sqlx::query(
        "SELECT id, case_id, capture_state, sha256_hex, byte_len, media_type,
                no_payload_reason, parent_evidence_id, data_origin,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM evidence_metadata WHERE id = $1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "EvidenceMetadataRecord", "evidence_metadata.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "EvidenceMetadataRecord",
    })?;

    map_evidence_row(&row)
}

async fn create_finding_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    f: &Finding,
) -> StorageResult<()> {
    let ftype = finding_type_str(f.finding_type());
    let src_ts = encode_source_timestamp(f.collection().source_timestamp());
    let payload_json = encode_payload_json(f.payload())?;

    let result = sqlx::query(
        "INSERT INTO findings (
            id, case_id, investigation_id, collected_by, evidence_id, finding_type,
            source_id, source_name, source_locator_kind, source_locator_value, data_origin,
            status, confidence_level, confidence_rationale, severity_level,
            collected_at, source_timestamp_state, source_timestamp, source_timezone_kind,
            source_timezone_value, source_raw_timestamp, source_ts_unavailable_reason,
            collector_version, payload_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19,
            ?20, ?21, ?22,
            ?23, ?24
         )",
    )
    .bind(f.id().as_str())
    .bind(f.case_id().as_str())
    .bind(f.collection().investigation_id().as_str())
    .bind(f.collection().collected_by().as_str())
    .bind(f.evidence().evidence_id().as_str())
    .bind(ftype)
    .bind(f.source().source_id().as_str())
    .bind(f.source().source_name())
    .bind(locator_kind_str(f.source().locator()))
    .bind(f.source().locator().as_str())
    .bind(data_origin_str(f.source().data_origin()))
    .bind(f.status().as_str())
    .bind(f.confidence().level().as_str())
    .bind(f.confidence().rationale())
    .bind(f.severity().as_str())
    .bind(f.collection().collected_at().to_rfc3339())
    .bind(src_ts.state)
    .bind(src_ts.timestamp_rfc3339)
    .bind(src_ts.timezone_kind)
    .bind(src_ts.timezone_value)
    .bind(src_ts.raw_original)
    .bind(src_ts.unavailable_reason)
    .bind(f.collection().collector_version())
    .bind(payload_json)
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "Finding", "findings.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "findings.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn create_finding_pg<'e, E: PgExecutor<'e>>(executor: E, f: &Finding) -> StorageResult<()> {
    let ftype = finding_type_str(f.finding_type());
    let src_ts = encode_source_timestamp(f.collection().source_timestamp());
    let payload_json = encode_payload_json(f.payload())?;

    let result = sqlx::query(
        "INSERT INTO findings (
            id, case_id, investigation_id, collected_by, evidence_id, finding_type,
            source_id, source_name, source_locator_kind, source_locator_value, data_origin,
            status, confidence_level, confidence_rationale, severity_level,
            collected_at, source_timestamp_state, source_timestamp, source_timezone_kind,
            source_timezone_value, source_raw_timestamp, source_ts_unavailable_reason,
            collector_version, payload_json
         ) VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9, $10, $11,
            $12, $13, $14, $15,
            $16::text::timestamptz, $17, $18::text::timestamptz, $19,
            $20, $21, $22,
            $23, $24::jsonb
         )",
    )
    .bind(f.id().as_str())
    .bind(f.case_id().as_str())
    .bind(f.collection().investigation_id().as_str())
    .bind(f.collection().collected_by().as_str())
    .bind(f.evidence().evidence_id().as_str())
    .bind(ftype)
    .bind(f.source().source_id().as_str())
    .bind(f.source().source_name())
    .bind(locator_kind_str(f.source().locator()))
    .bind(f.source().locator().as_str())
    .bind(data_origin_str(f.source().data_origin()))
    .bind(f.status().as_str())
    .bind(f.confidence().level().as_str())
    .bind(f.confidence().rationale())
    .bind(f.severity().as_str())
    .bind(f.collection().collected_at().to_rfc3339())
    .bind(src_ts.state)
    .bind(src_ts.timestamp_rfc3339)
    .bind(src_ts.timezone_kind)
    .bind(src_ts.timezone_value)
    .bind(src_ts.raw_original)
    .bind(src_ts.unavailable_reason)
    .bind(f.collection().collector_version())
    .bind(payload_json)
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "Finding", "findings.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "findings.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

macro_rules! sqlite_finding_select {
    ($clause:literal) => {
        concat!(
            "SELECT f.id, f.case_id, f.investigation_id, f.collected_by, f.evidence_id, f.finding_type,
                    f.source_id, f.source_name, f.source_locator_kind, f.source_locator_value, f.data_origin,
                    f.status, f.confidence_level, f.confidence_rationale, f.severity_level,
                    f.collected_at, f.source_timestamp_state, f.source_timestamp, f.source_timezone_kind,
                    f.source_timezone_value, f.source_raw_timestamp, f.source_ts_unavailable_reason,
                    f.collector_version, f.payload_json,
                    i.mode AS investigation_mode,
                    em.capture_state AS ev_capture_state, em.sha256_hex AS ev_sha256_hex,
                    em.byte_len AS ev_byte_len, em.media_type AS ev_media_type,
                    em.no_payload_reason AS ev_no_payload_reason, em.parent_evidence_id AS ev_parent_id
             FROM findings f
             JOIN investigations i ON i.id = f.investigation_id
             JOIN evidence_metadata em ON em.id = f.evidence_id ",
            $clause
        )
    };
}

macro_rules! pg_finding_select {
    ($clause:literal) => {
        concat!(
            "SELECT f.id, f.case_id, f.investigation_id, f.collected_by, f.evidence_id, f.finding_type,
                    f.source_id, f.source_name, f.source_locator_kind, f.source_locator_value, f.data_origin,
                    f.status, f.confidence_level, f.confidence_rationale, f.severity_level,
                    to_char(f.collected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS collected_at,
                    f.source_timestamp_state,
                    to_char(f.source_timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS source_timestamp,
                    f.source_timezone_kind,
                    f.source_timezone_value, f.source_raw_timestamp, f.source_ts_unavailable_reason,
                    f.collector_version, f.payload_json::text AS payload_json,
                    i.mode AS investigation_mode,
                    em.capture_state AS ev_capture_state, em.sha256_hex AS ev_sha256_hex,
                    em.byte_len AS ev_byte_len, em.media_type AS ev_media_type,
                    em.no_payload_reason AS ev_no_payload_reason, em.parent_evidence_id AS ev_parent_id
             FROM findings f
             JOIN investigations i ON i.id = f.investigation_id
             JOIN evidence_metadata em ON em.id = f.evidence_id ",
            $clause
        )
    };
}

async fn get_finding_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &FindingId,
) -> StorageResult<Finding> {
    let row = sqlx::query(sqlite_finding_select!("WHERE f.id = ?1"))
        .bind(id.as_str())
        .fetch_optional(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "Finding", "findings.get_by_id"))?
        .ok_or(StorageError::RecordNotFound { entity: "Finding" })?;

    map_finding_row(&row)
}

async fn get_finding_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &FindingId,
) -> StorageResult<Finding> {
    let row = sqlx::query(pg_finding_select!("WHERE f.id = $1"))
        .bind(id.as_str())
        .fetch_optional(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "Finding", "findings.get_by_id"))?
        .ok_or(StorageError::RecordNotFound { entity: "Finding" })?;

    map_finding_row(&row)
}

async fn list_by_case_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
) -> StorageResult<Vec<Finding>> {
    let rows = sqlx::query(sqlite_finding_select!(
        "WHERE f.case_id = ?1 ORDER BY f.collected_at ASC"
    ))
    .bind(case_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "Finding", "findings.list_by_case"))?;

    rows.iter().map(map_finding_row).collect()
}

async fn list_by_case_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
) -> StorageResult<Vec<Finding>> {
    let rows = sqlx::query(pg_finding_select!(
        "WHERE f.case_id = $1 ORDER BY f.collected_at ASC"
    ))
    .bind(case_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "Finding", "findings.list_by_case"))?;

    rows.iter().map(map_finding_row).collect()
}

async fn list_by_inv_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    investigation_id: &InvestigationId,
) -> StorageResult<Vec<Finding>> {
    let rows = sqlx::query(sqlite_finding_select!(
        "WHERE f.investigation_id = ?1 ORDER BY f.collected_at ASC"
    ))
    .bind(investigation_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "Finding", "findings.list_by_investigation"))?;

    rows.iter().map(map_finding_row).collect()
}

async fn list_by_inv_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    investigation_id: &InvestigationId,
) -> StorageResult<Vec<Finding>> {
    let rows = sqlx::query(pg_finding_select!(
        "WHERE f.investigation_id = $1 ORDER BY f.collected_at ASC"
    ))
    .bind(investigation_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "Finding", "findings.list_by_investigation"))?;

    rows.iter().map(map_finding_row).collect()
}

fn build_evidence_reference(
    ev_id_str: String,
    capture_state: &str,
    sha256_hex: Option<String>,
    byte_len: Option<i64>,
    media_type: Option<String>,
    no_payload_reason: Option<String>,
    parent_id_str: Option<String>,
) -> StorageResult<EvidenceReference> {
    let ev_id = EvidenceId::new(ev_id_str).map_err(|_| StorageError::MappingFailure {
        entity: "EvidenceReference",
        field: "id",
        reason: "persisted evidence id failed validation",
    })?;
    let parent_id = match parent_id_str {
        Some(p) => Some(
            EvidenceId::new(p).map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "parent_evidence_id",
                reason: "persisted parent_evidence_id failed validation",
            })?,
        ),
        None => None,
    };

    match capture_state {
        "CAPTURED" => {
            let hex = sha256_hex.ok_or(StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "sha256_hex",
                reason: "missing sha256_hex on CAPTURED evidence",
            })?;
            let digest = Sha256Digest::parse(&hex).map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "sha256_hex",
                reason: "invalid sha256_hex",
            })?;
            let raw_len = byte_len.ok_or(StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "byte_len",
                reason: "missing byte_len on CAPTURED evidence",
            })?;
            let len_u64 = u64::try_from(raw_len).map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "byte_len",
                reason: "negative byte_len",
            })?;
            EvidenceReference::captured(ev_id, digest, len_u64, media_type.as_deref(), parent_id)
                .map_err(|_| StorageError::MappingFailure {
                    entity: "EvidenceReference",
                    field: "evidence",
                    reason: "captured evidence failed domain validation",
                })
        }
        "NO_PAYLOAD" => {
            let reason = no_payload_reason.ok_or(StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "no_payload_reason",
                reason: "missing no_payload_reason on NO_PAYLOAD evidence",
            })?;
            EvidenceReference::no_payload(ev_id, reason).map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceReference",
                field: "evidence",
                reason: "no-payload evidence failed domain validation",
            })
        }
        _ => Err(StorageError::MappingFailure {
            entity: "EvidenceReference",
            field: "capture_state",
            reason: "unrecognized capture_state",
        }),
    }
}

fn map_evidence_row<R: Row>(row: &R) -> StorageResult<EvidenceMetadataRecord>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<i64>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let id_str: String = row
        .try_get("id")
        .map_err(|_| StorageError::MappingFailure {
            entity: "EvidenceMetadataRecord",
            field: "id",
            reason: "missing id",
        })?;
    let case_str: String = row
        .try_get("case_id")
        .map_err(|_| StorageError::MappingFailure {
            entity: "EvidenceMetadataRecord",
            field: "case_id",
            reason: "missing case_id",
        })?;
    let capture_state: String =
        row.try_get("capture_state")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "capture_state",
                reason: "missing capture_state",
            })?;
    let sha256_hex: Option<String> =
        row.try_get("sha256_hex")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "sha256_hex",
                reason: "invalid sha256_hex column",
            })?;
    let byte_len: Option<i64> =
        row.try_get("byte_len")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "byte_len",
                reason: "invalid byte_len column",
            })?;
    let media_type: Option<String> =
        row.try_get("media_type")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "media_type",
                reason: "invalid media_type column",
            })?;
    let no_payload_reason: Option<String> =
        row.try_get("no_payload_reason")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "no_payload_reason",
                reason: "invalid no_payload_reason column",
            })?;
    let parent_id: Option<String> =
        row.try_get("parent_evidence_id")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "parent_evidence_id",
                reason: "invalid parent_evidence_id column",
            })?;
    let origin_str: String =
        row.try_get("data_origin")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "data_origin",
                reason: "missing data_origin",
            })?;
    let created_str: String =
        row.try_get("created_at")
            .map_err(|_| StorageError::MappingFailure {
                entity: "EvidenceMetadataRecord",
                field: "created_at",
                reason: "missing created_at",
            })?;

    let case_id = CaseId::new(case_str).map_err(|_| StorageError::MappingFailure {
        entity: "EvidenceMetadataRecord",
        field: "case_id",
        reason: "invalid case_id",
    })?;
    let evidence = build_evidence_reference(
        id_str,
        &capture_state,
        sha256_hex,
        byte_len,
        media_type,
        no_payload_reason,
        parent_id,
    )?;
    let data_origin = parse_data_origin(&origin_str)?;
    let created_at = parse_timestamp(&created_str, "EvidenceMetadataRecord", "created_at")?;

    Ok(EvidenceMetadataRecord {
        case_id,
        evidence,
        data_origin,
        created_at,
    })
}

fn map_finding_row<R: Row>(row: &R) -> StorageResult<Finding>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<i64>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let get_str = |col: &'static str| -> StorageResult<String> {
        row.try_get(col).map_err(|_| StorageError::MappingFailure {
            entity: "Finding",
            field: col,
            reason: "missing or invalid text column",
        })
    };
    let get_opt_str = |col: &'static str| -> StorageResult<Option<String>> {
        row.try_get(col).map_err(|_| StorageError::MappingFailure {
            entity: "Finding",
            field: col,
            reason: "invalid optional text column",
        })
    };

    let id = FindingId::new(get_str("id")?).map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "id",
        reason: "invalid finding id",
    })?;
    let case_id = CaseId::new(get_str("case_id")?).map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "case_id",
        reason: "invalid case id",
    })?;
    let investigation_id = InvestigationId::new(get_str("investigation_id")?).map_err(|_| {
        StorageError::MappingFailure {
            entity: "Finding",
            field: "investigation_id",
            reason: "invalid investigation id",
        }
    })?;
    let collected_by = InvestigatorId::new(get_str("collected_by")?).map_err(|_| {
        StorageError::MappingFailure {
            entity: "Finding",
            field: "collected_by",
            reason: "invalid collected_by id",
        }
    })?;

    let finding_type = parse_finding_type(&get_str("finding_type")?)?;
    let source_id =
        SourceId::new(get_str("source_id")?).map_err(|_| StorageError::MappingFailure {
            entity: "Finding",
            field: "source_id",
            reason: "invalid source_id",
        })?;
    let source_name = get_str("source_name")?;
    let locator = parse_locator(
        &get_str("source_locator_kind")?,
        &get_str("source_locator_value")?,
    )?;
    let data_origin = parse_data_origin(&get_str("data_origin")?)?;
    let source =
        SourceReference::new(source_id, source_name, locator, data_origin).map_err(|_| {
            StorageError::MappingFailure {
                entity: "Finding",
                field: "source",
                reason: "persisted source failed domain validation",
            }
        })?;

    let status = parse_finding_status(&get_str("status")?)?;
    let conf_level = parse_confidence_level(&get_str("confidence_level")?)?;
    let conf_rationale = get_str("confidence_rationale")?;
    let confidence = ConfidenceAssessment::new(conf_level, conf_rationale).map_err(|_| {
        StorageError::MappingFailure {
            entity: "Finding",
            field: "confidence",
            reason: "persisted confidence failed domain validation",
        }
    })?;
    let severity = parse_severity_level(&get_str("severity_level")?)?;

    let collected_at = parse_timestamp(&get_str("collected_at")?, "Finding", "collected_at")?;
    let source_timestamp = decode_source_timestamp(
        &get_str("source_timestamp_state")?,
        get_opt_str("source_timestamp")?.as_deref(),
        get_opt_str("source_timezone_kind")?.as_deref(),
        get_opt_str("source_timezone_value")?.as_deref(),
        get_opt_str("source_raw_timestamp")?.as_deref(),
        get_opt_str("source_ts_unavailable_reason")?.as_deref(),
    )?;
    let mode = crate::codec::parse_investigation_mode(&get_str("investigation_mode")?)?;
    let collector_version = get_str("collector_version")?;
    let collection = CollectionMetadata::new(
        collected_at,
        collected_by,
        investigation_id,
        mode,
        source_timestamp,
        collector_version,
    )
    .map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "collection",
        reason: "persisted collection metadata failed domain validation",
    })?;

    let ev_byte_len: Option<i64> =
        row.try_get("ev_byte_len")
            .map_err(|_| StorageError::MappingFailure {
                entity: "Finding",
                field: "ev_byte_len",
                reason: "invalid evidence byte_len",
            })?;
    let evidence = build_evidence_reference(
        get_str("evidence_id")?,
        &get_str("ev_capture_state")?,
        get_opt_str("ev_sha256_hex")?,
        ev_byte_len,
        get_opt_str("ev_media_type")?,
        get_opt_str("ev_no_payload_reason")?,
        get_opt_str("ev_parent_id")?,
    )?;

    let payload = decode_payload_json(&get_str("payload_json")?)?;

    Finding::try_new(FindingSpec {
        id,
        case_id,
        finding_type,
        source,
        collection,
        confidence,
        evidence,
        status,
        severity,
        payload,
    })
    .map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "finding",
        reason: "persisted finding violated domain invariants",
    })
}

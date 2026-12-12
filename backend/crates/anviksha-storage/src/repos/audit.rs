//! Append-oriented persistence repository for [`AuditEvent`] records.
//!
//! No update or delete methods are exposed through this repository.
//! Note: This provides append-oriented database persistence only; cryptographic
//! tamper-evidence and hash chaining are deferred to future stages.

use anviksha_core::{CaseId, InvestigatorId};
use anviksha_security::{AuditEvent, AuditEventId, AuditEventSpec};
use sqlx::{PgExecutor, Row, SqliteExecutor};

use crate::codec::{
    audit_action_str, audit_decision_str, audit_resource_str, decode_audit_metadata,
    encode_audit_metadata, parse_audit_action, parse_audit_decision, parse_audit_resource,
    parse_request_origin, parse_timestamp,
};
use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Append-oriented repository for security audit events.
pub struct AuditRepository;

impl AuditRepository {
    /// Appends a new audit event. Duplicate event IDs return `DuplicateRecord`.
    pub async fn append<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        event: &AuditEvent,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => append_sqlite(p, event).await,
                PoolInner::Postgres(p) => append_pg(p, event).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => append_sqlite(&mut **t, event).await,
                TxInner::Postgres(t) => append_pg(&mut **t, event).await,
            },
        }
    }

    /// Retrieves a single audit event by ID.
    pub async fn get_by_id<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        event_id: &AuditEventId,
    ) -> StorageResult<AuditEvent> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => get_by_id_sqlite(p, event_id).await,
                PoolInner::Postgres(p) => get_by_id_pg(p, event_id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => get_by_id_sqlite(&mut **t, event_id).await,
                TxInner::Postgres(t) => get_by_id_pg(&mut **t, event_id).await,
            },
        }
    }

    /// Lists audit events associated with a specific case in chronological order.
    pub async fn list_by_case<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
    ) -> StorageResult<Vec<AuditEvent>> {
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
}

async fn append_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    event: &AuditEvent,
) -> StorageResult<()> {
    let metadata_json = encode_audit_metadata(event.metadata())?;
    let result = sqlx::query(
        "INSERT INTO audit_events (
            event_id, actor_id, action, resource_type, resource_id, case_id,
            decision, occurred_at, reason, origin, metadata_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(event.event_id().as_str())
    .bind(event.actor_id().map(|id| id.as_str()))
    .bind(audit_action_str(event.action()))
    .bind(audit_resource_str(event.resource_type()))
    .bind(event.resource_id())
    .bind(event.case_id().map(|id| id.as_str()))
    .bind(audit_decision_str(event.decision()))
    .bind(event.timestamp().to_rfc3339())
    .bind(event.reason())
    .bind(event.origin().as_str())
    .bind(metadata_json)
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "AuditEvent", "audit_events.append"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "audit_events.append",
            reason: "insert did not confirm persisted audit event",
        });
    }
    Ok(())
}

async fn append_pg<'e, E: PgExecutor<'e>>(executor: E, event: &AuditEvent) -> StorageResult<()> {
    let metadata_json = encode_audit_metadata(event.metadata())?;
    let result = sqlx::query(
        "INSERT INTO audit_events (
            event_id, actor_id, action, resource_type, resource_id, case_id,
            decision, occurred_at, reason, origin, metadata_json
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::timestamptz, $9, $10, $11::jsonb)",
    )
    .bind(event.event_id().as_str())
    .bind(event.actor_id().map(|id| id.as_str()))
    .bind(audit_action_str(event.action()))
    .bind(audit_resource_str(event.resource_type()))
    .bind(event.resource_id())
    .bind(event.case_id().map(|id| id.as_str()))
    .bind(audit_decision_str(event.decision()))
    .bind(event.timestamp().to_rfc3339())
    .bind(event.reason())
    .bind(event.origin().as_str())
    .bind(metadata_json)
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "AuditEvent", "audit_events.append"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "audit_events.append",
            reason: "insert did not confirm persisted audit event",
        });
    }
    Ok(())
}

async fn get_by_id_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    event_id: &AuditEventId,
) -> StorageResult<AuditEvent> {
    let row = sqlx::query(
        "SELECT event_id, actor_id, action, resource_type, resource_id, case_id,
                decision, occurred_at, reason, origin, metadata_json
         FROM audit_events WHERE event_id = ?1",
    )
    .bind(event_id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "AuditEvent", "audit_events.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "AuditEvent",
    })?;

    map_audit_row(&row)
}

async fn get_by_id_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    event_id: &AuditEventId,
) -> StorageResult<AuditEvent> {
    let row = sqlx::query(
        "SELECT event_id, actor_id, action, resource_type, resource_id, case_id,
                decision,
                to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                reason, origin, metadata_json::text AS metadata_json
         FROM audit_events WHERE event_id = $1",
    )
    .bind(event_id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "AuditEvent", "audit_events.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "AuditEvent",
    })?;

    map_audit_row(&row)
}

async fn list_by_case_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
) -> StorageResult<Vec<AuditEvent>> {
    let rows = sqlx::query(
        "SELECT event_id, actor_id, action, resource_type, resource_id, case_id,
                decision, occurred_at, reason, origin, metadata_json
         FROM audit_events WHERE case_id = ?1 ORDER BY occurred_at ASC",
    )
    .bind(case_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "AuditEvent", "audit_events.list_by_case"))?;

    rows.iter().map(map_audit_row).collect()
}

async fn list_by_case_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
) -> StorageResult<Vec<AuditEvent>> {
    let rows = sqlx::query(
        "SELECT event_id, actor_id, action, resource_type, resource_id, case_id,
                decision,
                to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                reason, origin, metadata_json::text AS metadata_json
         FROM audit_events WHERE case_id = $1 ORDER BY occurred_at ASC",
    )
    .bind(case_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "AuditEvent", "audit_events.list_by_case"))?;

    rows.iter().map(map_audit_row).collect()
}

fn map_audit_row<R: Row>(row: &R) -> StorageResult<AuditEvent>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let get_str = |col: &'static str| -> StorageResult<String> {
        row.try_get(col).map_err(|_| StorageError::MappingFailure {
            entity: "AuditEvent",
            field: col,
            reason: "missing or invalid text column",
        })
    };
    let get_opt_str = |col: &'static str| -> StorageResult<Option<String>> {
        row.try_get(col).map_err(|_| StorageError::MappingFailure {
            entity: "AuditEvent",
            field: col,
            reason: "invalid optional text column",
        })
    };

    let event_id =
        AuditEventId::new(get_str("event_id")?).map_err(|_| StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "event_id",
            reason: "invalid persisted event_id",
        })?;
    let actor_id = match get_opt_str("actor_id")? {
        Some(raw) => Some(
            InvestigatorId::new(raw).map_err(|_| StorageError::MappingFailure {
                entity: "AuditEvent",
                field: "actor_id",
                reason: "invalid persisted actor_id",
            })?,
        ),
        None => None,
    };
    let action = parse_audit_action(&get_str("action")?)?;
    let resource_type = parse_audit_resource(&get_str("resource_type")?)?;
    let resource_id = get_opt_str("resource_id")?;
    let case_id = match get_opt_str("case_id")? {
        Some(raw) => Some(CaseId::new(raw).map_err(|_| StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "case_id",
            reason: "invalid persisted case_id",
        })?),
        None => None,
    };
    let decision = parse_audit_decision(&get_str("decision")?)?;
    let timestamp = parse_timestamp(&get_str("occurred_at")?, "AuditEvent", "occurred_at")?;
    let reason = get_str("reason")?;
    let origin = parse_request_origin(&get_str("origin")?)?;
    let metadata = decode_audit_metadata(&get_str("metadata_json")?)?;

    AuditEvent::try_new(AuditEventSpec {
        event_id,
        actor_id,
        action,
        resource_type,
        resource_id,
        case_id,
        decision,
        timestamp,
        reason,
        origin,
        metadata,
    })
    .map_err(|_| StorageError::MappingFailure {
        entity: "AuditEvent",
        field: "audit_event",
        reason: "persisted audit event violated security domain rules",
    })
}

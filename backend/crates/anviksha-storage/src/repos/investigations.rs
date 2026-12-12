//! Persistence repository for [`InvestigationIdentity`] records.

use anviksha_core::{
    CaseId, InvestigationId, InvestigationIdentity, InvestigationStatus, InvestigatorId,
};
use sqlx::{PgExecutor, Row, SqliteExecutor};

use crate::codec::{parse_investigation_mode, parse_investigation_status, parse_timestamp};
use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Repository operations for tracked investigation execution jobs.
pub struct InvestigationRepository;

impl InvestigationRepository {
    /// Persists a new investigation job record.
    pub async fn create<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        investigation: &InvestigationIdentity,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => create_sqlite(p, investigation).await,
                PoolInner::Postgres(p) => create_pg(p, investigation).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => create_sqlite(&mut **t, investigation).await,
                TxInner::Postgres(t) => create_pg(&mut **t, investigation).await,
            },
        }
    }

    /// Retrieves an investigation job by ID.
    pub async fn get_by_id<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &InvestigationId,
    ) -> StorageResult<InvestigationIdentity> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => get_by_id_sqlite(p, id).await,
                PoolInner::Postgres(p) => get_by_id_pg(p, id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => get_by_id_sqlite(&mut **t, id).await,
                TxInner::Postgres(t) => get_by_id_pg(&mut **t, id).await,
            },
        }
    }

    /// Lists investigation jobs scoped to a single case.
    pub async fn list_by_case<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
    ) -> StorageResult<Vec<InvestigationIdentity>> {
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

    /// Updates investigation status explicitly after domain transition validation.
    pub async fn update_status<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &InvestigationId,
        next_status: InvestigationStatus,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => update_status_sqlite(p, id, next_status).await,
                PoolInner::Postgres(p) => update_status_pg(p, id, next_status).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => update_status_sqlite(&mut **t, id, next_status).await,
                TxInner::Postgres(t) => update_status_pg(&mut **t, id, next_status).await,
            },
        }
    }
}

async fn create_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    inv: &InvestigationIdentity,
) -> StorageResult<()> {
    let result = sqlx::query(
        "INSERT INTO investigations (id, case_id, mode, initiated_by, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(inv.id().as_str())
    .bind(inv.case_id().as_str())
    .bind(inv.mode().as_str())
    .bind(inv.initiated_by().as_str())
    .bind(inv.status().as_str())
    .bind(inv.created_at().to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "investigations.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn create_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    inv: &InvestigationIdentity,
) -> StorageResult<()> {
    let result = sqlx::query(
        "INSERT INTO investigations (id, case_id, mode, initiated_by, status, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::text::timestamptz)",
    )
    .bind(inv.id().as_str())
    .bind(inv.case_id().as_str())
    .bind(inv.mode().as_str())
    .bind(inv.initiated_by().as_str())
    .bind(inv.status().as_str())
    .bind(inv.created_at().to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "investigations.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn get_by_id_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &InvestigationId,
) -> StorageResult<InvestigationIdentity> {
    let row = sqlx::query(
        "SELECT id, case_id, mode, initiated_by, status, created_at
         FROM investigations WHERE id = ?1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "InvestigationIdentity",
    })?;

    map_investigation_row(&row)
}

async fn get_by_id_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &InvestigationId,
) -> StorageResult<InvestigationIdentity> {
    let row = sqlx::query(
        "SELECT id, case_id, mode, initiated_by, status,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM investigations WHERE id = $1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "InvestigationIdentity",
    })?;

    map_investigation_row(&row)
}

async fn list_by_case_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
) -> StorageResult<Vec<InvestigationIdentity>> {
    let rows = sqlx::query(
        "SELECT id, case_id, mode, initiated_by, status, created_at
         FROM investigations WHERE case_id = ?1 ORDER BY created_at ASC",
    )
    .bind(case_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.list_by_case"))?;

    rows.iter().map(map_investigation_row).collect()
}

async fn list_by_case_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
) -> StorageResult<Vec<InvestigationIdentity>> {
    let rows = sqlx::query(
        "SELECT id, case_id, mode, initiated_by, status,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM investigations WHERE case_id = $1 ORDER BY created_at ASC",
    )
    .bind(case_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.list_by_case"))?;

    rows.iter().map(map_investigation_row).collect()
}

async fn update_status_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &InvestigationId,
    next_status: InvestigationStatus,
) -> StorageResult<()> {
    let result = sqlx::query("UPDATE investigations SET status = ?1 WHERE id = ?2")
        .bind(next_status.as_str())
        .bind(id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.update_status"))?;

    if result.rows_affected() == 0 {
        return Err(StorageError::RecordNotFound {
            entity: "InvestigationIdentity",
        });
    }
    Ok(())
}

async fn update_status_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &InvestigationId,
    next_status: InvestigationStatus,
) -> StorageResult<()> {
    let result = sqlx::query("UPDATE investigations SET status = $1 WHERE id = $2")
        .bind(next_status.as_str())
        .bind(id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "InvestigationIdentity", "investigations.update_status"))?;

    if result.rows_affected() == 0 {
        return Err(StorageError::RecordNotFound {
            entity: "InvestigationIdentity",
        });
    }
    Ok(())
}

fn map_investigation_row<R: Row>(row: &R) -> StorageResult<InvestigationIdentity>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let id_str: String = row
        .try_get("id")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "id",
            reason: "missing or invalid id column",
        })?;
    let case_str: String = row
        .try_get("case_id")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "case_id",
            reason: "missing or invalid case_id column",
        })?;
    let mode_str: String = row
        .try_get("mode")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "mode",
            reason: "missing or invalid mode column",
        })?;
    let by_str: String = row
        .try_get("initiated_by")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "initiated_by",
            reason: "missing or invalid initiated_by column",
        })?;
    let status_str: String = row
        .try_get("status")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "status",
            reason: "missing or invalid status column",
        })?;
    let created_str: String =
        row.try_get("created_at")
            .map_err(|_| StorageError::MappingFailure {
                entity: "InvestigationIdentity",
                field: "created_at",
                reason: "missing or invalid created_at column",
            })?;

    let id = InvestigationId::new(id_str).map_err(|_| StorageError::MappingFailure {
        entity: "InvestigationIdentity",
        field: "id",
        reason: "persisted investigation id failed validation",
    })?;
    let case_id = CaseId::new(case_str).map_err(|_| StorageError::MappingFailure {
        entity: "InvestigationIdentity",
        field: "case_id",
        reason: "persisted case_id failed validation",
    })?;
    let mode = parse_investigation_mode(&mode_str)?;
    let initiated_by = InvestigatorId::new(by_str).map_err(|_| StorageError::MappingFailure {
        entity: "InvestigationIdentity",
        field: "initiated_by",
        reason: "persisted initiated_by failed validation",
    })?;
    let target_status = parse_investigation_status(&status_str)?;
    let created_at = parse_timestamp(&created_str, "InvestigationIdentity", "created_at")?;

    let mut inv = InvestigationIdentity::new(id, case_id, mode, initiated_by, created_at);
    // Replay stored status validly from Pending -> target_status
    match target_status {
        InvestigationStatus::Pending => {}
        InvestigationStatus::Running => {
            inv.transition_status(InvestigationStatus::Running)
                .map_err(|_| StorageError::MappingFailure {
                    entity: "InvestigationIdentity",
                    field: "status",
                    reason: "invalid persisted status transition",
                })?;
        }
        InvestigationStatus::Completed
        | InvestigationStatus::CompletedWithRestrictions
        | InvestigationStatus::Failed
        | InvestigationStatus::Cancelled => {
            inv.transition_status(InvestigationStatus::Running)
                .map_err(|_| StorageError::MappingFailure {
                    entity: "InvestigationIdentity",
                    field: "status",
                    reason: "invalid persisted status transition",
                })?;
            inv.transition_status(target_status)
                .map_err(|_| StorageError::MappingFailure {
                    entity: "InvestigationIdentity",
                    field: "status",
                    reason: "invalid persisted terminal status",
                })?;
        }
    }
    Ok(inv)
}

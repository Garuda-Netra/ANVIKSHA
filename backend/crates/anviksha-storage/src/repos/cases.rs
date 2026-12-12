//! Persistence repository for [`CaseIdentity`] records.

use anviksha_core::{CaseId, CaseIdentity, CaseStatus, InvestigatorId};
use sqlx::{PgExecutor, Row, SqliteExecutor};

use crate::codec::{parse_case_status, parse_timestamp};
use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Repository operations for case isolation boundaries.
pub struct CaseRepository;

impl CaseRepository {
    /// Persists a new case. Never overwrites existing cases on conflict.
    pub async fn create<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case: &CaseIdentity,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => create_sqlite(p, case).await,
                PoolInner::Postgres(p) => create_pg(p, case).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => create_sqlite(&mut **t, case).await,
                TxInner::Postgres(t) => create_pg(&mut **t, case).await,
            },
        }
    }

    /// Retrieves a case by ID, returning `RecordNotFound` when absent.
    pub async fn get_by_id<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &CaseId,
    ) -> StorageResult<CaseIdentity> {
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

    /// Lists all cases ordered by creation time ascending.
    pub async fn list_all<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
    ) -> StorageResult<Vec<CaseIdentity>> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => list_sqlite(p).await,
                PoolInner::Postgres(p) => list_pg(p).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => list_sqlite(&mut **t).await,
                TxInner::Postgres(t) => list_pg(&mut **t).await,
            },
        }
    }

    /// Explicitly updates a case lifecycle status after validating the domain transition.
    pub async fn update_status<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &CaseId,
        next_status: CaseStatus,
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
    case: &CaseIdentity,
) -> StorageResult<()> {
    let result = sqlx::query(
        "INSERT INTO cases (id, case_code, title, lead_investigator_id, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(case.id().as_str())
    .bind(case.case_code())
    .bind(case.title())
    .bind(case.lead_investigator().as_str())
    .bind(case.status().as_str())
    .bind(case.created_at().to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "cases.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn create_pg<'e, E: PgExecutor<'e>>(executor: E, case: &CaseIdentity) -> StorageResult<()> {
    let result = sqlx::query(
        "INSERT INTO cases (id, case_code, title, lead_investigator_id, status, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::text::timestamptz)",
    )
    .bind(case.id().as_str())
    .bind(case.case_code())
    .bind(case.title())
    .bind(case.lead_investigator().as_str())
    .bind(case.status().as_str())
    .bind(case.created_at().to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "cases.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn get_by_id_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &CaseId,
) -> StorageResult<CaseIdentity> {
    let row = sqlx::query(
        "SELECT id, case_code, title, lead_investigator_id, status, created_at
         FROM cases WHERE id = ?1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "CaseIdentity",
    })?;

    map_case_row(&row)
}

async fn get_by_id_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &CaseId,
) -> StorageResult<CaseIdentity> {
    let row = sqlx::query(
        "SELECT id, case_code, title, lead_investigator_id, status,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM cases WHERE id = $1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "CaseIdentity",
    })?;

    map_case_row(&row)
}

async fn list_sqlite<'e, E: SqliteExecutor<'e>>(executor: E) -> StorageResult<Vec<CaseIdentity>> {
    let rows = sqlx::query(
        "SELECT id, case_code, title, lead_investigator_id, status, created_at
         FROM cases ORDER BY created_at ASC",
    )
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.list_all"))?;

    rows.iter().map(map_case_row).collect()
}

async fn list_pg<'e, E: PgExecutor<'e>>(executor: E) -> StorageResult<Vec<CaseIdentity>> {
    let rows = sqlx::query(
        "SELECT id, case_code, title, lead_investigator_id, status,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM cases ORDER BY created_at ASC",
    )
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.list_all"))?;

    rows.iter().map(map_case_row).collect()
}

async fn update_status_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &CaseId,
    next_status: CaseStatus,
) -> StorageResult<()> {
    let result = sqlx::query("UPDATE cases SET status = ?1 WHERE id = ?2")
        .bind(next_status.as_str())
        .bind(id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.update_status"))?;

    if result.rows_affected() == 0 {
        return Err(StorageError::RecordNotFound {
            entity: "CaseIdentity",
        });
    }
    Ok(())
}

async fn update_status_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &CaseId,
    next_status: CaseStatus,
) -> StorageResult<()> {
    let result = sqlx::query("UPDATE cases SET status = $1 WHERE id = $2")
        .bind(next_status.as_str())
        .bind(id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "CaseIdentity", "cases.update_status"))?;

    if result.rows_affected() == 0 {
        return Err(StorageError::RecordNotFound {
            entity: "CaseIdentity",
        });
    }
    Ok(())
}

fn map_case_row<R: Row>(row: &R) -> StorageResult<CaseIdentity>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let id_str: String = row
        .try_get("id")
        .map_err(|_| StorageError::MappingFailure {
            entity: "CaseIdentity",
            field: "id",
            reason: "missing or invalid id column",
        })?;
    let case_code: String = row
        .try_get("case_code")
        .map_err(|_| StorageError::MappingFailure {
            entity: "CaseIdentity",
            field: "case_code",
            reason: "missing or invalid case_code column",
        })?;
    let title: String = row
        .try_get("title")
        .map_err(|_| StorageError::MappingFailure {
            entity: "CaseIdentity",
            field: "title",
            reason: "missing or invalid title column",
        })?;
    let lead_str: String =
        row.try_get("lead_investigator_id")
            .map_err(|_| StorageError::MappingFailure {
                entity: "CaseIdentity",
                field: "lead_investigator_id",
                reason: "missing or invalid lead_investigator_id column",
            })?;
    let status_str: String = row
        .try_get("status")
        .map_err(|_| StorageError::MappingFailure {
            entity: "CaseIdentity",
            field: "status",
            reason: "missing or invalid status column",
        })?;
    let created_str: String =
        row.try_get("created_at")
            .map_err(|_| StorageError::MappingFailure {
                entity: "CaseIdentity",
                field: "created_at",
                reason: "missing or invalid created_at column",
            })?;

    let id = CaseId::new(id_str).map_err(|_| StorageError::MappingFailure {
        entity: "CaseIdentity",
        field: "id",
        reason: "persisted case id failed validation",
    })?;
    let lead = InvestigatorId::new(lead_str).map_err(|_| StorageError::MappingFailure {
        entity: "CaseIdentity",
        field: "lead_investigator_id",
        reason: "persisted lead_investigator_id failed validation",
    })?;
    let status = parse_case_status(&status_str)?;
    let created_at = parse_timestamp(&created_str, "CaseIdentity", "created_at")?;

    CaseIdentity::new(id, case_code, title, lead, status, created_at).map_err(|_| {
        StorageError::MappingFailure {
            entity: "CaseIdentity",
            field: "case",
            reason: "persisted case failed domain validation",
        }
    })
}

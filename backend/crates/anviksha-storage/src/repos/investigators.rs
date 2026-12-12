//! Persistence repository for [`InvestigatorIdentity`] records.

use anviksha_core::{InvestigatorId, InvestigatorIdentity, Timestamp};
use sqlx::{PgExecutor, Row, SqliteExecutor};

use crate::codec::{parse_role, parse_timestamp};
use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Repository operations for investigator identities (stores no passwords or tokens).
pub struct InvestigatorRepository;

impl InvestigatorRepository {
    /// Inserts a new investigator record. Fails with `DuplicateRecord` on ID or username collision.
    pub async fn create<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        investigator: &InvestigatorIdentity,
        created_at: Timestamp,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => create_sqlite(p, investigator, created_at).await,
                PoolInner::Postgres(p) => create_pg(p, investigator, created_at).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => create_sqlite(&mut **t, investigator, created_at).await,
                TxInner::Postgres(t) => create_pg(&mut **t, investigator, created_at).await,
            },
        }
    }

    /// Retrieves an investigator by ID, returning `RecordNotFound` when absent.
    pub async fn get_by_id<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        id: &InvestigatorId,
    ) -> StorageResult<InvestigatorIdentity> {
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

    /// Retrieves an investigator by username, returning `RecordNotFound` when absent.
    pub async fn get_by_username<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        username: &str,
    ) -> StorageResult<InvestigatorIdentity> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => get_by_username_sqlite(p, username).await,
                PoolInner::Postgres(p) => get_by_username_pg(p, username).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => get_by_username_sqlite(&mut **t, username).await,
                TxInner::Postgres(t) => get_by_username_pg(&mut **t, username).await,
            },
        }
    }
}

async fn create_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    inv: &InvestigatorIdentity,
    created_at: Timestamp,
) -> StorageResult<()> {
    let result = sqlx::query(
        "INSERT INTO investigators (id, username, display_name, role, is_active, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(inv.id().as_str())
    .bind(inv.username())
    .bind(inv.display_name())
    .bind(inv.role().as_str())
    .bind(inv.is_active())
    .bind(created_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "investigators.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn create_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    inv: &InvestigatorIdentity,
    created_at: Timestamp,
) -> StorageResult<()> {
    let result = sqlx::query(
        "INSERT INTO investigators (id, username, display_name, role, is_active, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::text::timestamptz)",
    )
    .bind(inv.id().as_str())
    .bind(inv.username())
    .bind(inv.display_name())
    .bind(inv.role().as_str())
    .bind(inv.is_active())
    .bind(created_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.create"))?;

    if result.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "investigators.create",
            reason: "insert did not confirm persisted row",
        });
    }
    Ok(())
}

async fn get_by_id_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    id: &InvestigatorId,
) -> StorageResult<InvestigatorIdentity> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, is_active, created_at
         FROM investigators WHERE id = ?1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "InvestigatorIdentity",
    })?;

    map_investigator_row(&row)
}

async fn get_by_id_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    id: &InvestigatorId,
) -> StorageResult<InvestigatorIdentity> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, is_active,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM investigators WHERE id = $1",
    )
    .bind(id.as_str())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.get_by_id"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "InvestigatorIdentity",
    })?;

    map_investigator_row(&row)
}

async fn get_by_username_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    username: &str,
) -> StorageResult<InvestigatorIdentity> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, is_active, created_at
         FROM investigators WHERE username = ?1",
    )
    .bind(username)
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.get_by_username"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "InvestigatorIdentity",
    })?;

    map_investigator_row(&row)
}

async fn get_by_username_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    username: &str,
) -> StorageResult<InvestigatorIdentity> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, is_active,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM investigators WHERE username = $1",
    )
    .bind(username)
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.get_by_username"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "InvestigatorIdentity",
    })?;

    map_investigator_row(&row)
}

pub(crate) fn map_investigator_row<R: Row>(row: &R) -> StorageResult<InvestigatorIdentity>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> bool: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let id_str: String = row
        .try_get("id")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigatorIdentity",
            field: "id",
            reason: "missing or invalid id column",
        })?;
    let username: String = row
        .try_get("username")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigatorIdentity",
            field: "username",
            reason: "missing or invalid username column",
        })?;
    let display_name: Option<String> =
        row.try_get("display_name")
            .map_err(|_| StorageError::MappingFailure {
                entity: "InvestigatorIdentity",
                field: "display_name",
                reason: "invalid display_name column",
            })?;
    let role_str: String = row
        .try_get("role")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigatorIdentity",
            field: "role",
            reason: "missing or invalid role column",
        })?;
    let is_active: bool = row
        .try_get("is_active")
        .map_err(|_| StorageError::MappingFailure {
            entity: "InvestigatorIdentity",
            field: "is_active",
            reason: "missing or invalid is_active column",
        })?;
    let created_at_str: String =
        row.try_get("created_at")
            .map_err(|_| StorageError::MappingFailure {
                entity: "InvestigatorIdentity",
                field: "created_at",
                reason: "missing or invalid created_at column",
            })?;
    let _ = parse_timestamp(&created_at_str, "InvestigatorIdentity", "created_at")?;

    let id = InvestigatorId::new(id_str).map_err(|_| StorageError::MappingFailure {
        entity: "InvestigatorIdentity",
        field: "id",
        reason: "persisted investigator id failed domain validation",
    })?;
    let role = parse_role(&role_str)?;
    InvestigatorIdentity::new(id, username, display_name.as_deref(), role, is_active).map_err(
        |_| StorageError::MappingFailure {
            entity: "InvestigatorIdentity",
            field: "identity",
            reason: "persisted investigator failed domain validation",
        },
    )
}

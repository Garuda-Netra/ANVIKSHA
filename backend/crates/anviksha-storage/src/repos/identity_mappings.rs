//! Persistence repositories for OIDC `(issuer, subject)` mappings, investigator active/role
//! administration, and case-level investigator memberships.

use sqlx::{PgExecutor, Row, SqliteExecutor};

use anviksha_core::{CaseId, InvestigatorId, InvestigatorIdentity, InvestigatorRole, Timestamp};
use anviksha_security::ExternalIdentityClaim;

use crate::error::{map_sqlx_error, StorageError, StorageResult};
use crate::pool::PoolInner;
use crate::repos::investigators::map_investigator_row;
use crate::repos::QueryExecutor;
use crate::tx::TxInner;

/// Repository managing trusted `(issuer, subject)` -> [`InvestigatorIdentity`] mappings.
///
/// Cross-issuer isolation is enforced by indexing on both `issuer` and `subject`.
/// Unmapped, unknown, or inactive investigators must fail authentication closed.
pub struct IdentityMappingRepository;

impl IdentityMappingRepository {
    /// Binds a validated `(issuer, subject)` external OIDC claim to an existing investigator.
    pub async fn bind<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        claim: &ExternalIdentityClaim,
        investigator_id: &InvestigatorId,
        created_at: Timestamp,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => bind_sqlite(p, claim, investigator_id, created_at).await,
                PoolInner::Postgres(p) => bind_pg(p, claim, investigator_id, created_at).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => {
                    bind_sqlite(&mut **t, claim, investigator_id, created_at).await
                }
                TxInner::Postgres(t) => bind_pg(&mut **t, claim, investigator_id, created_at).await,
            },
        }
    }

    /// Resolves `(issuer, subject)` to the provisioned ANVIKSHA investigator record.
    pub async fn resolve_investigator<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        claim: &ExternalIdentityClaim,
    ) -> StorageResult<InvestigatorIdentity> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => resolve_sqlite(p, claim).await,
                PoolInner::Postgres(p) => resolve_pg(p, claim).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => resolve_sqlite(&mut **t, claim).await,
                TxInner::Postgres(t) => resolve_pg(&mut **t, claim).await,
            },
        }
    }

    /// Updates an investigator's active flag explicitly.
    pub async fn set_active<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        investigator_id: &InvestigatorId,
        is_active: bool,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => set_active_sqlite(p, investigator_id, is_active).await,
                PoolInner::Postgres(p) => set_active_pg(p, investigator_id, is_active).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => set_active_sqlite(&mut **t, investigator_id, is_active).await,
                TxInner::Postgres(t) => set_active_pg(&mut **t, investigator_id, is_active).await,
            },
        }
    }

    /// Updates an investigator's database-managed role explicitly.
    pub async fn update_role<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        investigator_id: &InvestigatorId,
        role: InvestigatorRole,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => update_role_sqlite(p, investigator_id, role).await,
                PoolInner::Postgres(p) => update_role_pg(p, investigator_id, role).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => update_role_sqlite(&mut **t, investigator_id, role).await,
                TxInner::Postgres(t) => update_role_pg(&mut **t, investigator_id, role).await,
            },
        }
    }
}

/// Repository managing per-case investigator memberships for authorization isolation.
pub struct CaseMembershipRepository;

impl CaseMembershipRepository {
    /// Grants `investigator_id` membership on `case_id` (idempotent only if explicitly desired? No: duplicate fails cleanly).
    pub async fn grant<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        case_id: &CaseId,
        investigator_id: &InvestigatorId,
        granted_at: Timestamp,
    ) -> StorageResult<()> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => grant_sqlite(p, case_id, investigator_id, granted_at).await,
                PoolInner::Postgres(p) => grant_pg(p, case_id, investigator_id, granted_at).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => {
                    grant_sqlite(&mut **t, case_id, investigator_id, granted_at).await
                }
                TxInner::Postgres(t) => {
                    grant_pg(&mut **t, case_id, investigator_id, granted_at).await
                }
            },
        }
    }

    /// Lists all `CaseId`s explicitly assigned to `investigator_id`.
    pub async fn list_cases_for_investigator<'a, 't: 'a>(
        exec: impl Into<QueryExecutor<'a, 't>>,
        investigator_id: &InvestigatorId,
    ) -> StorageResult<Vec<CaseId>> {
        match exec.into() {
            QueryExecutor::Pool(pool) => match pool.inner() {
                PoolInner::Sqlite(p) => list_cases_sqlite(p, investigator_id).await,
                PoolInner::Postgres(p) => list_cases_pg(p, investigator_id).await,
            },
            QueryExecutor::Tx(tx) => match tx.inner_mut() {
                TxInner::Sqlite(t) => list_cases_sqlite(&mut **t, investigator_id).await,
                TxInner::Postgres(t) => list_cases_pg(&mut **t, investigator_id).await,
            },
        }
    }
}

async fn bind_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    claim: &ExternalIdentityClaim,
    investigator_id: &InvestigatorId,
    created_at: Timestamp,
) -> StorageResult<()> {
    let res = sqlx::query(
        "INSERT INTO investigator_oidc_mappings (issuer, subject, investigator_id, created_at)
         VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(claim.issuer())
    .bind(claim.subject())
    .bind(investigator_id.as_str())
    .bind(created_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "OidcIdentityMapping", "oidc_mappings.bind"))?;

    if res.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "oidc_mappings.bind",
            reason: "insert did not confirm persisted mapping",
        });
    }
    Ok(())
}

async fn bind_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    claim: &ExternalIdentityClaim,
    investigator_id: &InvestigatorId,
    created_at: Timestamp,
) -> StorageResult<()> {
    let res = sqlx::query(
        "INSERT INTO investigator_oidc_mappings (issuer, subject, investigator_id, created_at)
         VALUES ($1, $2, $3, $4::text::timestamptz)",
    )
    .bind(claim.issuer())
    .bind(claim.subject())
    .bind(investigator_id.as_str())
    .bind(created_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "OidcIdentityMapping", "oidc_mappings.bind"))?;

    if res.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "oidc_mappings.bind",
            reason: "insert did not confirm persisted mapping",
        });
    }
    Ok(())
}

async fn resolve_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    claim: &ExternalIdentityClaim,
) -> StorageResult<InvestigatorIdentity> {
    let row = sqlx::query(
        "SELECT i.id, i.username, i.display_name, i.role, i.is_active, i.created_at
         FROM investigator_oidc_mappings m
         INNER JOIN investigators i ON i.id = m.investigator_id
         WHERE m.issuer = ?1 AND m.subject = ?2",
    )
    .bind(claim.issuer())
    .bind(claim.subject())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "OidcIdentityMapping", "oidc_mappings.resolve"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "OidcIdentityMapping",
    })?;

    map_investigator_row(&row)
}

async fn resolve_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    claim: &ExternalIdentityClaim,
) -> StorageResult<InvestigatorIdentity> {
    let row = sqlx::query(
        "SELECT i.id, i.username, i.display_name, i.role, i.is_active,
                to_char(i.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
         FROM investigator_oidc_mappings m
         INNER JOIN investigators i ON i.id = m.investigator_id
         WHERE m.issuer = $1 AND m.subject = $2",
    )
    .bind(claim.issuer())
    .bind(claim.subject())
    .fetch_optional(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "OidcIdentityMapping", "oidc_mappings.resolve"))?
    .ok_or(StorageError::RecordNotFound {
        entity: "OidcIdentityMapping",
    })?;

    map_investigator_row(&row)
}

async fn set_active_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    investigator_id: &InvestigatorId,
    is_active: bool,
) -> StorageResult<()> {
    let res = sqlx::query("UPDATE investigators SET is_active = ?1 WHERE id = ?2")
        .bind(is_active)
        .bind(investigator_id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.set_active"))?;
    if res.rows_affected() != 1 {
        return Err(StorageError::RecordNotFound {
            entity: "InvestigatorIdentity",
        });
    }
    Ok(())
}

async fn set_active_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    investigator_id: &InvestigatorId,
    is_active: bool,
) -> StorageResult<()> {
    let res = sqlx::query("UPDATE investigators SET is_active = $1 WHERE id = $2")
        .bind(is_active)
        .bind(investigator_id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.set_active"))?;
    if res.rows_affected() != 1 {
        return Err(StorageError::RecordNotFound {
            entity: "InvestigatorIdentity",
        });
    }
    Ok(())
}

async fn update_role_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    investigator_id: &InvestigatorId,
    role: InvestigatorRole,
) -> StorageResult<()> {
    let res = sqlx::query("UPDATE investigators SET role = ?1 WHERE id = ?2")
        .bind(role.as_str())
        .bind(investigator_id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.update_role"))?;
    if res.rows_affected() != 1 {
        return Err(StorageError::RecordNotFound {
            entity: "InvestigatorIdentity",
        });
    }
    Ok(())
}

async fn update_role_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    investigator_id: &InvestigatorId,
    role: InvestigatorRole,
) -> StorageResult<()> {
    let res = sqlx::query("UPDATE investigators SET role = $1 WHERE id = $2")
        .bind(role.as_str())
        .bind(investigator_id.as_str())
        .execute(executor)
        .await
        .map_err(|e| map_sqlx_error(&e, "InvestigatorIdentity", "investigators.update_role"))?;
    if res.rows_affected() != 1 {
        return Err(StorageError::RecordNotFound {
            entity: "InvestigatorIdentity",
        });
    }
    Ok(())
}

async fn grant_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
    investigator_id: &InvestigatorId,
    granted_at: Timestamp,
) -> StorageResult<()> {
    let res = sqlx::query(
        "INSERT INTO case_memberships (case_id, investigator_id, granted_at)
         VALUES (?1, ?2, ?3)",
    )
    .bind(case_id.as_str())
    .bind(investigator_id.as_str())
    .bind(granted_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseMembership", "case_memberships.grant"))?;

    if res.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "case_memberships.grant",
            reason: "insert did not confirm membership",
        });
    }
    Ok(())
}

async fn grant_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    case_id: &CaseId,
    investigator_id: &InvestigatorId,
    granted_at: Timestamp,
) -> StorageResult<()> {
    let res = sqlx::query(
        "INSERT INTO case_memberships (case_id, investigator_id, granted_at)
         VALUES ($1, $2, $3::text::timestamptz)",
    )
    .bind(case_id.as_str())
    .bind(investigator_id.as_str())
    .bind(granted_at.to_rfc3339())
    .execute(executor)
    .await
    .map_err(|e| map_sqlx_error(&e, "CaseMembership", "case_memberships.grant"))?;

    if res.rows_affected() != 1 {
        return Err(StorageError::QueryFailure {
            operation: "case_memberships.grant",
            reason: "insert did not confirm membership",
        });
    }
    Ok(())
}

async fn list_cases_sqlite<'e, E: SqliteExecutor<'e>>(
    executor: E,
    investigator_id: &InvestigatorId,
) -> StorageResult<Vec<CaseId>> {
    let rows = sqlx::query(
        "SELECT case_id FROM case_memberships
         WHERE investigator_id = ?1
         ORDER BY granted_at ASC, case_id ASC",
    )
    .bind(investigator_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| {
        map_sqlx_error(
            &e,
            "CaseMembership",
            "case_memberships.list_by_investigator",
        )
    })?;

    map_case_id_rows(&rows)
}

async fn list_cases_pg<'e, E: PgExecutor<'e>>(
    executor: E,
    investigator_id: &InvestigatorId,
) -> StorageResult<Vec<CaseId>> {
    let rows = sqlx::query(
        "SELECT case_id FROM case_memberships
         WHERE investigator_id = $1
         ORDER BY granted_at ASC, case_id ASC",
    )
    .bind(investigator_id.as_str())
    .fetch_all(executor)
    .await
    .map_err(|e| {
        map_sqlx_error(
            &e,
            "CaseMembership",
            "case_memberships.list_by_investigator",
        )
    })?;

    map_case_id_rows(&rows)
}

fn map_case_id_rows<R: Row>(rows: &[R]) -> StorageResult<Vec<CaseId>>
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        let raw: String = row
            .try_get("case_id")
            .map_err(|_| StorageError::MappingFailure {
                entity: "CaseMembership",
                field: "case_id",
                reason: "missing or invalid case_id column",
            })?;
        let cid = CaseId::new(raw).map_err(|_| StorageError::MappingFailure {
            entity: "CaseMembership",
            field: "case_id",
            reason: "persisted case_id failed domain validation",
        })?;
        ids.push(cid);
    }
    Ok(ids)
}

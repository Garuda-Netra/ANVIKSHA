//! Typed, credential-safe storage error definitions.

use std::fmt;

use sqlx::error::ErrorKind;

/// Result alias for storage operations.
pub type StorageResult<T> = Result<T, StorageError>;

/// Safe storage error categories.
///
/// Raw `sqlx::Error` strings and connection URLs are intentionally excluded from
/// all variants so database credentials and SQL parameter values never leak.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    ConnectionFailure {
        backend: &'static str,
        reason: &'static str,
    },
    MigrationFailure {
        backend: &'static str,
        reason: &'static str,
    },
    QueryFailure {
        operation: &'static str,
        reason: &'static str,
    },
    RecordNotFound {
        entity: &'static str,
    },
    DuplicateRecord {
        entity: &'static str,
    },
    ConstraintViolation {
        entity: &'static str,
        reason: &'static str,
    },
    VersionConflict {
        entity: &'static str,
    },
    TransactionFailure {
        operation: &'static str,
        reason: &'static str,
    },
    UnsupportedConfiguration {
        reason: &'static str,
    },
    MappingFailure {
        entity: &'static str,
        field: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionFailure { backend, reason } => {
                write!(f, "database connection failure ({backend}): {reason}")
            }
            Self::MigrationFailure { backend, reason } => {
                write!(f, "database migration failure ({backend}): {reason}")
            }
            Self::QueryFailure { operation, reason } => {
                write!(f, "database query failure during `{operation}`: {reason}")
            }
            Self::RecordNotFound { entity } => {
                write!(f, "record not found for `{entity}`")
            }
            Self::DuplicateRecord { entity } => {
                write!(f, "duplicate record conflict for `{entity}`")
            }
            Self::ConstraintViolation { entity, reason } => {
                write!(f, "database constraint violation on `{entity}`: {reason}")
            }
            Self::VersionConflict { entity } => {
                write!(
                    f,
                    "optimistic concurrency version conflict updating `{entity}`"
                )
            }
            Self::TransactionFailure { operation, reason } => {
                write!(
                    f,
                    "database transaction failure during `{operation}`: {reason}"
                )
            }
            Self::UnsupportedConfiguration { reason } => {
                write!(f, "unsupported database configuration: {reason}")
            }
            Self::MappingFailure {
                entity,
                field,
                reason,
            } => write!(
                f,
                "failed to map persisted `{entity}` field `{field}`: {reason}"
            ),
        }
    }
}

impl std::error::Error for StorageError {}

pub(crate) fn map_sqlx_error(
    err: &sqlx::Error,
    entity: &'static str,
    operation: &'static str,
) -> StorageError {
    match err {
        sqlx::Error::RowNotFound => StorageError::RecordNotFound { entity },
        sqlx::Error::Database(db_err) => match db_err.kind() {
            ErrorKind::UniqueViolation => StorageError::DuplicateRecord { entity },
            ErrorKind::ForeignKeyViolation => StorageError::ConstraintViolation {
                entity,
                reason: "foreign key constraint failed",
            },
            ErrorKind::NotNullViolation => StorageError::ConstraintViolation {
                entity,
                reason: "not-null constraint failed",
            },
            ErrorKind::CheckViolation => StorageError::ConstraintViolation {
                entity,
                reason: "check constraint failed",
            },
            _ => StorageError::QueryFailure {
                operation,
                reason: "database rejected statement",
            },
        },
        sqlx::Error::PoolTimedOut => StorageError::QueryFailure {
            operation,
            reason: "connection pool acquisition timed out",
        },
        sqlx::Error::PoolClosed => StorageError::QueryFailure {
            operation,
            reason: "connection pool is closed",
        },
        sqlx::Error::Configuration(_) => StorageError::UnsupportedConfiguration {
            reason: "invalid database connection options",
        },
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) => StorageError::QueryFailure {
            operation,
            reason: "database transport I/O or TLS error",
        },
        _ => StorageError::QueryFailure {
            operation,
            reason: "database query execution failed",
        },
    }
}

pub(crate) fn map_connect_error(err: &sqlx::Error, backend: &'static str) -> StorageError {
    match err {
        sqlx::Error::PoolTimedOut => StorageError::ConnectionFailure {
            backend,
            reason: "timed out establishing database connection",
        },
        sqlx::Error::Configuration(_) => StorageError::UnsupportedConfiguration {
            reason: "invalid database connection string or options",
        },
        sqlx::Error::Tls(_) => StorageError::ConnectionFailure {
            backend,
            reason: "TLS handshake failed while connecting to database",
        },
        sqlx::Error::Io(_) => StorageError::ConnectionFailure {
            backend,
            reason: "network or filesystem I/O error while connecting",
        },
        _ => StorageError::ConnectionFailure {
            backend,
            reason: "unable to establish database connection",
        },
    }
}

//! Async database pool management, migrations, and health checks.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use anviksha_config::{AppConfig, DatabaseBackend, DatabaseConfig};
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, SqlitePool};

use crate::error::{map_connect_error, StorageError, StorageResult};
use crate::tx::StorageTransaction;

static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("./migrations/sqlite");
static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("./migrations/postgres");

/// Configurable pool limits and timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePoolConfig {
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_lifetime: Option<Duration>,
}

impl StoragePoolConfig {
    /// Sensible pool defaults tailored for the active backend.
    pub const fn for_backend(backend: DatabaseBackend) -> Self {
        match backend {
            DatabaseBackend::Sqlite => Self {
                // Single-writer discipline avoids SQLITE_BUSY under async write concurrency.
                max_connections: 1,
                min_connections: 1,
                acquire_timeout: Duration::from_secs(5),
                idle_timeout: Some(Duration::from_secs(300)),
                max_lifetime: None,
            },
            DatabaseBackend::Postgres => Self {
                max_connections: 16,
                min_connections: 2,
                acquire_timeout: Duration::from_secs(5),
                idle_timeout: Some(Duration::from_secs(300)),
                max_lifetime: Some(Duration::from_secs(1800)),
            },
        }
    }

    pub fn validate(&self) -> StorageResult<()> {
        if self.max_connections == 0 {
            return Err(StorageError::UnsupportedConfiguration {
                reason: "max_connections must be at least 1",
            });
        }
        if self.min_connections > self.max_connections {
            return Err(StorageError::UnsupportedConfiguration {
                reason: "min_connections cannot exceed max_connections",
            });
        }
        if self.acquire_timeout.is_zero() {
            return Err(StorageError::UnsupportedConfiguration {
                reason: "acquire_timeout must be greater than zero",
            });
        }
        Ok(())
    }
}

/// Health status reported by `DatabasePool::health_check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
}

/// Database health report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseHealth {
    pub backend: DatabaseBackend,
    pub status: HealthStatus,
}

#[derive(Clone)]
pub(crate) enum PoolInner {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// Credential-safe asynchronous database pool wrapping PostgreSQL or SQLite.
#[derive(Clone)]
pub struct DatabasePool {
    backend: DatabaseBackend,
    inner: PoolInner,
}

impl fmt::Debug for DatabasePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabasePool")
            .field("backend", &self.backend)
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl DatabasePool {
    /// Connects using `AppConfig` and backend-appropriate pool defaults.
    pub async fn connect_from_app_config(config: &AppConfig) -> StorageResult<Self> {
        let pool_cfg = StoragePoolConfig::for_backend(config.database.backend());
        Self::connect(
            &config.database,
            config.app.environment.is_production(),
            pool_cfg,
        )
        .await
    }

    /// Connects to the configured PostgreSQL or SQLite backend without silent fallback.
    pub async fn connect(
        db_config: &DatabaseConfig,
        is_production: bool,
        pool_config: StoragePoolConfig,
    ) -> StorageResult<Self> {
        pool_config.validate()?;
        db_config
            .validate(is_production)
            .map_err(|_| StorageError::UnsupportedConfiguration {
                reason: "database configuration failed policy validation",
            })?;

        match db_config.backend() {
            DatabaseBackend::Sqlite => {
                let raw_url = db_config.expose_url();
                if is_production && (raw_url == "sqlite::memory:" || raw_url.ends_with(":memory:"))
                {
                    return Err(StorageError::UnsupportedConfiguration {
                        reason: "in-memory SQLite is prohibited in production",
                    });
                }

                let options = SqliteConnectOptions::from_str(raw_url)
                    .map_err(|_| StorageError::UnsupportedConfiguration {
                        reason: "invalid SQLite connection URL",
                    })?
                    .create_if_missing(true)
                    .foreign_keys(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal)
                    .busy_timeout(pool_config.acquire_timeout);

                let mut builder = SqlitePoolOptions::new()
                    .max_connections(pool_config.max_connections)
                    .min_connections(pool_config.min_connections)
                    .acquire_timeout(pool_config.acquire_timeout);

                if let Some(idle) = pool_config.idle_timeout {
                    builder = builder.idle_timeout(idle);
                }
                if let Some(life) = pool_config.max_lifetime {
                    builder = builder.max_lifetime(life);
                }

                let pool = builder
                    .connect_with(options)
                    .await
                    .map_err(|e| map_connect_error(&e, "sqlite"))?;

                Ok(Self {
                    backend: DatabaseBackend::Sqlite,
                    inner: PoolInner::Sqlite(pool),
                })
            }
            DatabaseBackend::Postgres => {
                let raw_url = db_config.expose_url();
                let options = PgConnectOptions::from_str(raw_url).map_err(|_| {
                    StorageError::UnsupportedConfiguration {
                        reason: "invalid PostgreSQL connection URL",
                    }
                })?;

                let mut builder = PgPoolOptions::new()
                    .max_connections(pool_config.max_connections)
                    .min_connections(pool_config.min_connections)
                    .acquire_timeout(pool_config.acquire_timeout);

                if let Some(idle) = pool_config.idle_timeout {
                    builder = builder.idle_timeout(idle);
                }
                if let Some(life) = pool_config.max_lifetime {
                    builder = builder.max_lifetime(life);
                }

                let pool = builder
                    .connect_with(options)
                    .await
                    .map_err(|e| map_connect_error(&e, "postgres"))?;

                Ok(Self {
                    backend: DatabaseBackend::Postgres,
                    inner: PoolInner::Postgres(pool),
                })
            }
        }
    }

    pub const fn backend(&self) -> DatabaseBackend {
        self.backend
    }

    pub(crate) fn inner(&self) -> &PoolInner {
        &self.inner
    }

    /// Runs versioned, idempotent schema migrations for the active backend.
    pub async fn migrate(&self) -> StorageResult<()> {
        match &self.inner {
            PoolInner::Sqlite(pool) => {
                SQLITE_MIGRATOR
                    .run(pool)
                    .await
                    .map_err(|_| StorageError::MigrationFailure {
                        backend: "sqlite",
                        reason: "SQLite schema migration failed",
                    })
            }
            PoolInner::Postgres(pool) => {
                POSTGRES_MIGRATOR
                    .run(pool)
                    .await
                    .map_err(|_| StorageError::MigrationFailure {
                        backend: "postgres",
                        reason: "PostgreSQL schema migration failed",
                    })
            }
        }
    }

    /// Verifies live database connectivity and pool responsiveness.
    pub async fn health_check(&self) -> StorageResult<DatabaseHealth> {
        let ping_result: Result<(i32,), sqlx::Error> = match &self.inner {
            PoolInner::Sqlite(pool) => sqlx::query_as("SELECT 1").fetch_one(pool).await,
            PoolInner::Postgres(pool) => sqlx::query_as("SELECT 1").fetch_one(pool).await,
        };

        match ping_result {
            Ok((1,)) => Ok(DatabaseHealth {
                backend: self.backend,
                status: HealthStatus::Healthy,
            }),
            Ok(_) => Err(StorageError::ConnectionFailure {
                backend: self.backend.as_str(),
                reason: "unexpected database health check response",
            }),
            Err(e) => Err(map_connect_error(&e, self.backend.as_str())),
        }
    }

    /// Begins an explicit database transaction (rolls back automatically if dropped uncommitted).
    pub async fn begin_tx(&self) -> StorageResult<StorageTransaction<'_>> {
        StorageTransaction::begin(self).await
    }

    /// Gracefully closes all pooled connections.
    pub async fn close(&self) {
        match &self.inner {
            PoolInner::Sqlite(pool) => pool.close().await,
            PoolInner::Postgres(pool) => pool.close().await,
        }
    }

    pub fn is_closed(&self) -> bool {
        match &self.inner {
            PoolInner::Sqlite(pool) => pool.is_closed(),
            PoolInner::Postgres(pool) => pool.is_closed(),
        }
    }
}

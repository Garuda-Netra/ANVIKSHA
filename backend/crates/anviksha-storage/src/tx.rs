//! Explicit database transaction wrapper supporting multi-step atomic operations.

use sqlx::{Postgres, Sqlite, Transaction};

use crate::error::{StorageError, StorageResult};
use crate::pool::{DatabasePool, PoolInner};

pub(crate) enum TxInner<'c> {
    Sqlite(Transaction<'c, Sqlite>),
    Postgres(Transaction<'c, Postgres>),
}

/// Active database transaction across SQLite or PostgreSQL.
///
/// Dropping a `StorageTransaction` without calling [`StorageTransaction::commit`]
/// triggers automatic rollback.
pub struct StorageTransaction<'c> {
    inner: TxInner<'c>,
}

impl<'c> StorageTransaction<'c> {
    pub(crate) async fn begin(pool: &'c DatabasePool) -> StorageResult<Self> {
        let inner = match pool.inner() {
            PoolInner::Sqlite(p) => {
                let tx = p
                    .begin()
                    .await
                    .map_err(|_| StorageError::TransactionFailure {
                        operation: "begin",
                        reason: "unable to start SQLite transaction",
                    })?;
                TxInner::Sqlite(tx)
            }
            PoolInner::Postgres(p) => {
                let tx = p
                    .begin()
                    .await
                    .map_err(|_| StorageError::TransactionFailure {
                        operation: "begin",
                        reason: "unable to start PostgreSQL transaction",
                    })?;
                TxInner::Postgres(tx)
            }
        };
        Ok(Self { inner })
    }

    pub(crate) fn inner_mut(&mut self) -> &mut TxInner<'c> {
        &mut self.inner
    }

    /// Commits all statements executed within this transaction.
    pub async fn commit(self) -> StorageResult<()> {
        match self.inner {
            TxInner::Sqlite(tx) => {
                tx.commit()
                    .await
                    .map_err(|_| StorageError::TransactionFailure {
                        operation: "commit",
                        reason: "failed to commit SQLite transaction",
                    })
            }
            TxInner::Postgres(tx) => {
                tx.commit()
                    .await
                    .map_err(|_| StorageError::TransactionFailure {
                        operation: "commit",
                        reason: "failed to commit PostgreSQL transaction",
                    })
            }
        }
    }

    /// Explicitly rolls back all statements executed within this transaction.
    pub async fn rollback(self) -> StorageResult<()> {
        match self.inner {
            TxInner::Sqlite(tx) => {
                tx.rollback()
                    .await
                    .map_err(|_| StorageError::TransactionFailure {
                        operation: "rollback",
                        reason: "failed to roll back SQLite transaction",
                    })
            }
            TxInner::Postgres(tx) => {
                tx.rollback()
                    .await
                    .map_err(|_| StorageError::TransactionFailure {
                        operation: "rollback",
                        reason: "failed to roll back PostgreSQL transaction",
                    })
            }
        }
    }
}

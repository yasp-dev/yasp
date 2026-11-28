//! Locked, all-or-nothing schema migrations.
//!
//! Every pending migration is applied inside ONE transaction that first takes a backend lock:
//! - Postgres: `pg_advisory_xact_lock` (released automatically at commit/rollback);
//! - SQLite: `BEGIN IMMEDIATE` (the write lock; a second process waits on `busy_timeout`).
//!
//! Both backends have transactional DDL, so a failed upgrade leaves the schema untouched, and
//! two instances starting at once apply migrations exactly once. Before applying anything we
//! refuse to continue if the database records migrations this binary does not know
//! (a newer schema).

use std::collections::HashSet;

use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, SqliteTransactionMode,
    Statement, TransactionOptions, TransactionTrait,
};
use sea_orm_migration::MigratorTrait;

use crate::{Error, Migrator, Result};

/// Arbitrary constant identifying yasp's migration advisory lock on Postgres.
const PG_MIGRATION_LOCK_KEY: i64 = 0x7961_7370_6d69_6772; // "yaspmigr"

/// What a migration run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub applied: Vec<String>,
}

/// Apply yasp's migrations. Safe to call concurrently from several processes.
pub async fn run(db: &DatabaseConnection) -> Result<Report> {
    run_with::<Migrator>(db).await
}

/// Apply the migrations of `M` (tests use their own migrators).
pub async fn run_with<M: MigratorTrait>(db: &DatabaseConnection) -> Result<Report> {
    let txn = begin_write(db).await?;
    if db.get_database_backend() == DbBackend::Postgres {
        txn.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT pg_advisory_xact_lock($1)",
            [PG_MIGRATION_LOCK_KEY.into()],
        ))
        .await?;
    }

    M::install(&txn).await?;
    guard_newer_schema::<M>(&txn).await?;

    let applied: Vec<String> = M::get_pending_migrations(&txn)
        .await?
        .iter()
        .map(|m| m.name().to_owned())
        .collect();
    M::up(&txn, None).await?;
    txn.commit().await?;

    for name in &applied {
        tracing::info!(migration = %name, "applied migration");
    }
    Ok(Report { applied })
}

/// Error out if the database has migrations recorded that `M` does not define.
pub async fn guard_newer_schema<M: MigratorTrait>(txn: &DatabaseTransaction) -> Result<()> {
    let known: HashSet<String> = M::migrations()
        .iter()
        .map(|m| m.name().to_owned())
        .collect();
    let unknown: Vec<String> = M::get_migration_models(txn)
        .await?
        .into_iter()
        .map(|m| m.version)
        .filter(|v| !known.contains(v))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(Error::SchemaTooNew { unknown })
    }
}

/// Begin a write transaction. On SQLite this is `BEGIN IMMEDIATE`, which takes the write lock up
/// front; yasp uses it for every write transaction so lock upgrades can't deadlock.
pub async fn begin_write<C>(db: &C) -> Result<DatabaseTransaction>
where
    C: ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>,
{
    let txn = match db.get_database_backend() {
        DbBackend::Sqlite => {
            db.begin_with_options(TransactionOptions {
                sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
                ..Default::default()
            })
            .await?
        }
        _ => db.begin().await?,
    };
    Ok(txn)
}

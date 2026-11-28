//! yasp persistence layer.
//!
//! One code path for SQLite and PostgreSQL, selected at runtime from the database URL.
//! Portability rules (see the implementation plan, section 6):
//! - timestamps are `BIGINT` unix milliseconds UTC ([`now_ms`]);
//! - primary keys are UUIDv7, except high-volume append tables (`BIGINT` autoincrement);
//! - enums are `TEXT`, validated in Rust; JSON only for opaque typed blobs;
//! - no backend-specific SQL outside small, tested `match backend` blocks.

mod connect;
mod entity;
pub mod lease;
pub mod migrate;
mod migrations;
pub mod repo;

pub use connect::{Backend, connect, connect_with, options};
pub use migrations::{CORE_TABLES, Migrator, V03_TABLES, all_tables};
pub use sea_orm::{self, DatabaseConnection, DbErr};

/// Errors from the persistence layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Db(#[from] DbErr),

    #[error("building query: {0}")]
    Query(#[from] sea_orm::sea_query::error::Error),

    #[error("unsupported database URL scheme (expected sqlite:// or postgres://): {0}")]
    UnsupportedUrl(String),

    #[error(
        "the database schema is newer than this yasp binary (unknown migrations: {}); \
         upgrade the binary or restore a backup taken before the upgrade",
        unknown.join(", ")
    )]
    SchemaTooNew { unknown: Vec<String> },

    /// Input failed validation; the message is safe to show to the user.
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },

    /// A unique key (usually a slug) is already taken.
    #[error("{0} already exists")]
    Conflict(String),

    /// The row to update or link does not exist.
    #[error("{0} not found")]
    NotFound(&'static str),

    /// Encryption or key-check failure.
    #[error(transparent)]
    Crypto(yasp_crypto::Error),

    /// A stored value could not be decoded. Means a bug or manual edits to the database.
    #[error("corrupt value in {table}.{column}: {value}")]
    Corrupt {
        table: &'static str,
        column: &'static str,
        value: String,
    },
}

impl From<yasp_model::SpecError> for Error {
    fn from(e: yasp_model::SpecError) -> Self {
        Self::Invalid {
            field: e.field,
            reason: e.reason,
        }
    }
}

/// Maps unique-key violations to [`Error::Conflict`] naming `what`; passes others through.
pub(crate) fn conflict(what: &str) -> impl FnOnce(DbErr) -> Error + '_ {
    move |e| match e.sql_err() {
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_)) => Error::Conflict(what.to_owned()),
        _ => Error::Db(e),
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Current time as unix milliseconds (UTC). All persisted timestamps use this unit.
pub fn now_ms() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Writes a consistent, compacted copy of a SQLite database to `path` (`VACUUM INTO`),
/// safe while yasp keeps running.
///
/// # Errors
/// Not SQLite, or the copy failed.
pub async fn sqlite_backup(db: &DatabaseConnection, path: &std::path::Path) -> Result<()> {
    use sea_orm::ConnectionTrait;
    if db.get_database_backend() != sea_orm::DatabaseBackend::Sqlite {
        return Err(Error::Invalid {
            field: "database",
            reason: "only SQLite databases can be copied this way".into(),
        });
    }
    let target = path.to_string_lossy().replace('\'', "''");
    db.execute_unprepared(&format!("VACUUM INTO '{target}'"))
        .await?;
    Ok(())
}

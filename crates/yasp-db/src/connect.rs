use std::time::Duration;

use sea_orm::sqlx::sqlite::{SqliteJournalMode, SqliteSynchronous};
use sea_orm::{ConnectOptions, Database, DatabaseConnection};

use crate::{Error, Result};

/// The database backend in use, derived from the URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    pub fn from_url(url: &str) -> Result<Self> {
        if url.starts_with("sqlite:") {
            Ok(Self::Sqlite)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Ok(Self::Postgres)
        } else {
            // Never echo credentials back: keep only the scheme.
            let scheme = url.split(':').next().unwrap_or_default();
            Err(Error::UnsupportedUrl(format!("{scheme}:")))
        }
    }
}

/// Connection options with yasp's defaults applied for the URL's backend.
///
/// SQLite: WAL, `synchronous=NORMAL`, foreign keys on, 5 s busy timeout, file created if missing.
/// All yasp write transactions on SQLite use `BEGIN IMMEDIATE` so lock upgrades never deadlock.
/// Postgres: `application_name=yasp`.
pub fn options(url: &str) -> Result<ConnectOptions> {
    let backend = Backend::from_url(url)?;
    let mut opts = ConnectOptions::new(url.to_owned());
    opts.connect_timeout(Duration::from_secs(10))
        .acquire_timeout(Duration::from_secs(10))
        .sqlx_logging(false);
    match backend {
        Backend::Sqlite => {
            opts.max_connections(8).map_sqlx_sqlite_opts(|o| {
                o.create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal)
                    .foreign_keys(true)
                    .busy_timeout(Duration::from_secs(5))
            });
        }
        Backend::Postgres => {
            opts.max_connections(16).set_application_name("yasp");
        }
    }
    Ok(opts)
}

/// Connect using [`options`] for `url`.
pub async fn connect(url: &str) -> Result<DatabaseConnection> {
    connect_with(options(url)?).await
}

/// Connect with caller-adjusted options (start from [`options`]).
pub async fn connect_with(opts: ConnectOptions) -> Result<DatabaseConnection> {
    Ok(Database::connect(opts).await?)
}

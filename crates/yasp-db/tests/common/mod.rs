//! Test database harness.
//!
//! `YASP_TEST_DB` selects the backend:
//! - unset or `sqlite`: a fresh SQLite file in the temp dir per test (file-based so WAL and
//!   multi-connection behaviour is real);
//! - `postgres://…`: a fresh schema per test in that database.
#![allow(dead_code, clippy::unwrap_used)]

use std::path::PathBuf;

use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend};

#[derive(Debug)]
enum Kind {
    Sqlite { path: PathBuf },
    Postgres { url: String, schema: String },
}

#[derive(Debug)]
pub struct TestDb {
    pub db: DatabaseConnection,
    kind: Kind,
}

impl TestDb {
    pub async fn new() -> Self {
        let id = uuid::Uuid::now_v7().simple().to_string();
        match std::env::var("YASP_TEST_DB") {
            Ok(url) if url.starts_with("postgres") => {
                let schema = format!("t_{id}");
                let admin = yasp_db::connect(&url).await.unwrap();
                admin
                    .execute_unprepared(&format!("CREATE SCHEMA \"{schema}\""))
                    .await
                    .unwrap();
                admin.close().await.unwrap();
                let kind = Kind::Postgres { url, schema };
                let db = connect_kind(&kind).await;
                Self { db, kind }
            }
            _ => {
                let path = std::env::temp_dir().join(format!("yasp-test-{id}.db"));
                let kind = Kind::Sqlite { path };
                let db = connect_kind(&kind).await;
                Self { db, kind }
            }
        }
    }

    /// A second, independent connection pool to the same database (simulates a second process).
    pub async fn connect_again(&self) -> DatabaseConnection {
        connect_kind(&self.kind).await
    }

    pub fn backend(&self) -> DbBackend {
        self.db.get_database_backend()
    }

    /// Schema (Postgres) the test runs in; `None` on SQLite.
    pub fn pg_schema(&self) -> Option<&str> {
        match &self.kind {
            Kind::Postgres { schema, .. } => Some(schema),
            Kind::Sqlite { .. } => None,
        }
    }

    /// Best-effort cleanup; call at the end of each test.
    pub async fn cleanup(self) {
        let _ = self.db.close().await;
        match self.kind {
            Kind::Sqlite { path } => {
                for suffix in ["", "-wal", "-shm"] {
                    let mut p = path.clone().into_os_string();
                    p.push(suffix);
                    let _ = std::fs::remove_file(p);
                }
            }
            Kind::Postgres { url, schema } => {
                if let Ok(admin) = yasp_db::connect(&url).await {
                    let _ = admin
                        .execute_unprepared(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
                        .await;
                    let _ = admin.close().await;
                }
            }
        }
    }
}

async fn connect_kind(kind: &Kind) -> DatabaseConnection {
    match kind {
        Kind::Sqlite { path } => {
            let url = format!("sqlite://{}", path.display());
            yasp_db::connect(&url).await.unwrap()
        }
        Kind::Postgres { url, schema } => {
            let mut opts = yasp_db::options(url).unwrap();
            opts.set_schema_search_path(schema.clone());
            yasp_db::connect_with(opts).await.unwrap()
        }
    }
}

//! Schema snapshot per backend (plan §12). Applying every migration to an empty database
//! must produce exactly the committed snapshot. A diff means a migration changed. That is
//! fine before release; after release only new migrations may change the schema.
//!
//! Refresh after an intended change:
//! `YASP_UPDATE_SNAPSHOTS=1 cargo test -p yasp-db --test schema` (once per backend).
#![allow(clippy::unwrap_used)]

mod common;

use std::path::PathBuf;

use common::TestDb;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use yasp_db::migrate;

async fn rows(t: &TestDb, sql: &str, cols: usize) -> Vec<String> {
    let rows =
        t.db.query_all_raw(Statement::from_string(t.backend(), sql))
            .await
            .unwrap();
    rows.iter()
        .map(|r| {
            (0..cols)
                .map(|i| {
                    r.try_get_by_index::<Option<String>>(i)
                        .unwrap()
                        .unwrap_or_else(|| "NULL".into())
                })
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .collect()
}

async fn dump(t: &TestDb) -> String {
    let mut out = Vec::new();
    match t.backend() {
        DbBackend::Sqlite => {
            out.extend(
                rows(
                    t,
                    "SELECT type, name, sql FROM sqlite_master \
                     WHERE name NOT LIKE 'sqlite_%' ORDER BY tbl_name, type DESC, name",
                    3,
                )
                .await,
            );
        }
        _ => {
            out.push("## columns".into());
            out.extend(
                rows(
                    t,
                    "SELECT table_name::text, column_name::text, data_type::text, is_nullable::text, \
                     column_default::text FROM information_schema.columns \
                     WHERE table_schema = current_schema() ORDER BY table_name, ordinal_position",
                    5,
                )
                .await,
            );
            out.push("## constraints".into());
            out.extend(
                rows(
                    t,
                    "SELECT conrelid::regclass::text, conname::text, pg_get_constraintdef(oid) \
                     FROM pg_constraint WHERE connamespace = current_schema()::regnamespace \
                     ORDER BY 1, 2",
                    3,
                )
                .await,
            );
            out.push("## indexes".into());
            out.extend(
                rows(
                    t,
                    "SELECT tablename::text, indexname::text, indexdef FROM pg_indexes \
                     WHERE schemaname = current_schema() ORDER BY 1, 2",
                    3,
                )
                .await,
            );
        }
    }
    let mut s = out.join("\n") + "\n";
    if let Some(schema) = t.pg_schema() {
        s = s.replace(schema, "<schema>");
    }
    s
}

#[tokio::test]
async fn schema_matches_snapshot() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    let got = dump(&t).await;
    let name = match t.backend() {
        DbBackend::Sqlite => "schema.sqlite.txt",
        _ => "schema.postgres.txt",
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(name);
    if std::env::var_os("YASP_UPDATE_SNAPSHOTS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &got).unwrap();
    }
    let want = std::fs::read_to_string(&path).unwrap_or_default();
    t.cleanup().await;
    assert!(
        got == want,
        "schema differs from {}; rerun with YASP_UPDATE_SNAPSHOTS=1 if intended\n--- got ---\n{got}",
        path.display()
    );
}

#[tokio::test]
async fn every_core_table_exists_and_is_empty() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    for table in yasp_db::all_tables() {
        let n =
            t.db.query_one_raw(Statement::from_string(
                t.backend(),
                format!("SELECT COUNT(*) FROM {table}"),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index::<i64>(0)
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    t.cleanup().await;
}

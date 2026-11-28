//! Migration runner: idempotence, concurrency (two "processes"), newer-schema refusal and
//! all-or-nothing upgrades. Runs on SQLite and Postgres (see `common`).
#![allow(clippy::unwrap_used)]

mod common;

use common::TestDb;
use sea_orm::sea_query::{Alias, Query};
use sea_orm::{ConnectionTrait, DbErr};
use sea_orm_migration::prelude::*;
use yasp_db::{Error, Migrator, migrate};

#[tokio::test]
async fn applies_once_and_is_idempotent() {
    let t = TestDb::new().await;
    let first = migrate::run(&t.db).await.unwrap();
    assert_eq!(first.applied.len(), Migrator::migrations().len());
    let second = migrate::run(&t.db).await.unwrap();
    assert!(second.applied.is_empty());
    // the first migration's tables exist
    t.db.execute_unprepared("SELECT key, value FROM meta")
        .await
        .unwrap();
    t.cleanup().await;
}

#[tokio::test]
async fn concurrent_instances_apply_exactly_once() {
    let t = TestDb::new().await;
    let a = t.connect_again().await;
    let b = t.connect_again().await;
    let (ra, rb) = tokio::join!(migrate::run(&a), migrate::run(&b));
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    let total = ra.applied.len() + rb.applied.len();
    assert_eq!(total, Migrator::migrations().len(), "{ra:?} / {rb:?}");
    a.close().await.unwrap();
    b.close().await.unwrap();
    t.cleanup().await;
}

#[tokio::test]
async fn refuses_newer_schema() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    let stmt = Query::insert()
        .into_table(Alias::new("yasp_migrations"))
        .columns([Alias::new("version"), Alias::new("applied_at")])
        .values([
            "m29990101_000001_from_the_future".into(),
            yasp_db::now_ms().into(),
        ])
        .unwrap()
        .to_owned();
    t.db.execute(&stmt).await.unwrap();

    match migrate::run(&t.db).await {
        Err(Error::SchemaTooNew { unknown }) => {
            assert_eq!(unknown, vec!["m29990101_000001_from_the_future".to_owned()]);
        }
        other => panic!("expected SchemaTooNew, got {other:?}"),
    }
    t.cleanup().await;
}

// --- all-or-nothing: a failing second migration must roll back the first ------------------

#[derive(DeriveIden)]
enum AtomicA {
    Table,
    Id,
}

struct CreateA;
impl MigrationName for CreateA {
    fn name(&self) -> &str {
        "m20990101_000001_create_a"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for CreateA {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(AtomicA::Table)
                    .col(ColumnDef::new(AtomicA::Id).integer().primary_key())
                    .to_owned(),
            )
            .await
    }
}

struct Boom;
impl MigrationName for Boom {
    fn name(&self) -> &str {
        "m20990101_000002_boom"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for Boom {
    async fn up(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("boom".into()))
    }
}

struct FailingMigrator;
#[async_trait::async_trait]
impl MigratorTrait for FailingMigrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![Box::new(CreateA), Box::new(Boom)]
    }
}

#[tokio::test]
async fn failed_upgrade_leaves_schema_untouched() {
    let t = TestDb::new().await;
    assert!(migrate::run_with::<FailingMigrator>(&t.db).await.is_err());
    assert!(
        t.db.execute_unprepared("SELECT id FROM atomic_a")
            .await
            .is_err(),
        "table from the first migration must have been rolled back"
    );
    t.cleanup().await;
}

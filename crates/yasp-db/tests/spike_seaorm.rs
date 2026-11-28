//! Issue #2: the SeaORM 2.0 spike. These are the portability properties the rest of yasp relies
//! on, checked on SQLite and Postgres. Table shapes mimic real yasp tables (an item with UUID/bool/
//! JSON/ms-timestamp columns; a `deliveries`-style queue).
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;

use common::TestDb;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{
    ColumnDef, Expr, ExprTrait, LockBehavior, LockType, OnConflict, Order, Query, Table,
};
use sea_orm::{ActiveValue::Set, DatabaseConnection, DbBackend, QueryOrder, Statement};
use serde_json::json;

mod item {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "spike_item")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        #[sea_orm(unique)]
        pub slug: String,
        pub flag: bool,
        pub payload: Json,
        pub created_at: i64,
        pub note: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

mod job {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "spike_job")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i64,
        pub status: String,
        pub run_at: i64,
        pub locked_until: Option<i64>,
        pub locked_by: Option<String>,
        pub attempts: i32,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Create the spike tables with the same schema-builder calls migrations will use.
async fn create_tables(db: &DatabaseConnection) {
    let item = Table::create()
        .table(item::Entity)
        .col(
            ColumnDef::new(item::Column::Id)
                .uuid()
                .not_null()
                .primary_key(),
        )
        .col(
            ColumnDef::new(item::Column::Slug)
                .text()
                .not_null()
                .unique_key(),
        )
        .col(ColumnDef::new(item::Column::Flag).boolean().not_null())
        .col(
            ColumnDef::new(item::Column::Payload)
                .json_binary()
                .not_null(),
        )
        .col(
            ColumnDef::new(item::Column::CreatedAt)
                .big_integer()
                .not_null(),
        )
        .col(ColumnDef::new(item::Column::Note).text().null())
        .to_owned();
    db.execute(&item).await.unwrap();

    let job = Table::create()
        .table(job::Entity)
        .col(
            ColumnDef::new(job::Column::Id)
                .big_integer()
                .not_null()
                .auto_increment()
                .primary_key(),
        )
        .col(ColumnDef::new(job::Column::Status).text().not_null())
        .col(ColumnDef::new(job::Column::RunAt).big_integer().not_null())
        .col(
            ColumnDef::new(job::Column::LockedUntil)
                .big_integer()
                .null(),
        )
        .col(ColumnDef::new(job::Column::LockedBy).text().null())
        .col(
            ColumnDef::new(job::Column::Attempts)
                .integer()
                .not_null()
                .default(0),
        )
        .to_owned();
    db.execute(&job).await.unwrap();
}

fn new_item(slug: &str, n: i64) -> item::ActiveModel {
    item::ActiveModel {
        id: Set(Uuid::now_v7()),
        slug: Set(slug.to_owned()),
        flag: Set(n % 2 == 0),
        payload: Set(json!({ "kind": "http", "n": n, "headers": { "x": ["a", "b"] } })),
        created_at: Set(1_764_000_000_000 + n),
        note: Set((n % 3 == 0).then(|| format!("note {n}"))),
    }
}

#[tokio::test]
async fn uuid_bool_json_bigint_roundtrip_and_storage() {
    let t = TestDb::new().await;
    create_tables(&t.db).await;

    let inserted = new_item("a", 4).insert(&t.db).await.unwrap();
    let read = item::Entity::find_by_id(inserted.id)
        .one(&t.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, inserted);
    assert!(read.flag);
    assert_eq!(read.payload["headers"]["x"][1], "b");
    assert_eq!(read.created_at, 1_764_000_000_004);

    // What actually lands on disk.
    match t.backend() {
        DbBackend::Sqlite => {
            let row = t
                .db
                .query_one_raw(Statement::from_string(
                    DbBackend::Sqlite,
                    "SELECT typeof(id), length(id), typeof(flag), typeof(payload), typeof(created_at) \
                     FROM spike_item",
                ))
                .await
                .unwrap()
                .unwrap();
            let got: (String, i64, String, String, String) = (
                row.try_get_by_index(0).unwrap(),
                row.try_get_by_index(1).unwrap(),
                row.try_get_by_index(2).unwrap(),
                row.try_get_by_index(3).unwrap(),
                row.try_get_by_index(4).unwrap(),
            );
            assert_eq!(
                got,
                (
                    "blob".into(),
                    16,
                    "integer".into(),
                    "text".into(),
                    "integer".into()
                )
            );
        }
        DbBackend::Postgres => {
            let rows =
                t.db.query_all_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT column_name, data_type FROM information_schema.columns \
                     WHERE table_name = 'spike_item' AND table_schema = $1 ORDER BY column_name",
                    [t.pg_schema().unwrap().into()],
                ))
                .await
                .unwrap();
            let types: Vec<(String, String)> = rows
                .iter()
                .map(|r| {
                    (
                        r.try_get_by_index(0).unwrap(),
                        r.try_get_by_index(1).unwrap(),
                    )
                })
                .collect();
            let expect = [
                ("created_at", "bigint"),
                ("flag", "boolean"),
                ("id", "uuid"),
                ("note", "text"),
                ("payload", "jsonb"),
                ("slug", "text"),
            ];
            let expect: Vec<(String, String)> = expect
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect();
            assert_eq!(types, expect);
        }
        other => unreachable!("{other:?}"),
    }
    t.cleanup().await;
}

#[tokio::test]
async fn uuid_v7_sorts_by_creation_on_both_backends() {
    let t = TestDb::new().await;
    create_tables(&t.db).await;
    let mut ids = Vec::new();
    for n in 0..50 {
        ids.push(
            new_item(&format!("s{n}"), n)
                .insert(&t.db)
                .await
                .unwrap()
                .id,
        );
    }
    let sorted: Vec<Uuid> = item::Entity::find()
        .order_by_asc(item::Column::Id)
        .all(&t.db)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(
        sorted, ids,
        "UUIDv7 must sort by creation (blob order on SQLite)"
    );
    t.cleanup().await;
}

#[tokio::test]
async fn insert_many_with_returning() {
    let t = TestDb::new().await;
    create_tables(&t.db).await;
    let rows = (0..5).map(|n| job::ActiveModel {
        status: Set("queued".into()),
        run_at: Set(n),
        ..Default::default()
    });
    let returned = job::Entity::insert_many(rows)
        .exec_with_returning(&t.db)
        .await
        .unwrap();
    assert_eq!(returned.len(), 5);
    let ids: HashSet<i64> = returned.iter().map(|m| m.id).collect();
    assert_eq!(ids.len(), 5);
    assert!(
        returned.iter().all(|m| m.attempts == 0),
        "DB default visible via RETURNING"
    );
    t.cleanup().await;
}

#[tokio::test]
async fn on_conflict_do_nothing_and_upsert() {
    let t = TestDb::new().await;
    create_tables(&t.db).await;
    new_item("dup", 1).insert(&t.db).await.unwrap();

    // DO NOTHING: no error, zero rows affected, original row kept.
    let affected = item::Entity::insert(new_item("dup", 2))
        .on_conflict(
            OnConflict::column(item::Column::Slug)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&t.db)
        .await
        .unwrap();
    assert_eq!(affected, 0);

    // DO UPDATE (upsert by slug).
    item::Entity::insert(new_item("dup", 3))
        .on_conflict(
            OnConflict::column(item::Column::Slug)
                .update_columns([item::Column::Payload, item::Column::CreatedAt])
                .to_owned(),
        )
        .exec_without_returning(&t.db)
        .await
        .unwrap();
    let all = item::Entity::find().all(&t.db).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].payload["n"], 3);
    t.cleanup().await;
}

/// The portable queue claim (plan §4.3): one `UPDATE … WHERE id IN (SELECT … LIMIT n
/// [FOR UPDATE SKIP LOCKED]) RETURNING id`. SeaQuery drops the lock clause on SQLite.
async fn claim(db: &DatabaseConnection, worker: &str, n: u64, now: i64) -> Vec<i64> {
    let pick = Query::select()
        .column(job::Column::Id)
        .from(job::Entity)
        .and_where(Expr::col(job::Column::Status).eq("queued"))
        .and_where(Expr::col(job::Column::RunAt).lte(now))
        .order_by(job::Column::RunAt, Order::Asc)
        .order_by(job::Column::Id, Order::Asc)
        .limit(n)
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .to_owned();
    let update = Query::update()
        .table(job::Entity)
        .value(job::Column::Status, "sending")
        .value(job::Column::LockedBy, worker)
        .value(job::Column::LockedUntil, now + 60_000)
        .value(
            job::Column::Attempts,
            Expr::col(job::Column::Attempts).add(1),
        )
        .and_where(Expr::col(job::Column::Id).in_subquery(pick))
        .and_where(Expr::col(job::Column::Status).eq("queued"))
        .returning_col(job::Column::Id)
        .to_owned();
    db.query_all(&update)
        .await
        .unwrap()
        .iter()
        .map(|r| r.try_get::<i64>("", "id").unwrap())
        .collect()
}

#[tokio::test]
async fn queue_claim_sql_shape() {
    let t = TestDb::new().await;
    let pick = Query::select()
        .column(job::Column::Id)
        .from(job::Entity)
        .limit(1)
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .to_owned();
    let sql = t.backend().build(&pick).to_string();
    match t.backend() {
        DbBackend::Postgres => assert!(sql.contains("FOR UPDATE SKIP LOCKED"), "{sql}"),
        _ => assert!(!sql.contains("FOR UPDATE"), "{sql}"),
    }
    t.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queue_claim_concurrent_exactly_once() {
    const JOBS: i64 = 500;
    let t = TestDb::new().await;
    create_tables(&t.db).await;
    let rows = (0..JOBS).map(|n| job::ActiveModel {
        status: Set("queued".into()),
        run_at: Set(n % 7),
        ..Default::default()
    });
    job::Entity::insert_many(rows)
        .exec_without_returning(&t.db)
        .await
        .unwrap();

    let mut handles = Vec::new();
    for w in 0..8 {
        let db = t.connect_again().await;
        handles.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            loop {
                let batch = claim(&db, &format!("w{w}"), 10, 1_000).await;
                if batch.is_empty() {
                    break;
                }
                mine.extend(batch);
            }
            db.close().await.unwrap();
            mine
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await.unwrap());
    }
    let unique: HashSet<i64> = all.iter().copied().collect();
    assert_eq!(
        all.len(),
        usize::try_from(JOBS).unwrap(),
        "every job claimed exactly once"
    );
    assert_eq!(unique.len(), all.len(), "no job claimed twice");

    let attempts: Vec<i32> = job::Entity::find()
        .all(&t.db)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.attempts)
        .collect();
    assert!(attempts.iter().all(|a| *a == 1));
    t.cleanup().await;
}

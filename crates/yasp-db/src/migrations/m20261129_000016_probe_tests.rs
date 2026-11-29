//! One-off probe tests: a check the dashboard asked one probe to run once. The spec is
//! stored sealed, since it may hold secret headers.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        // a check the dashboard asked one probe to run once (the spec sealed: it may hold
        // secret headers)
        T::new("probe_tests")
            .col(c::uuid_pk("id"))
            .col(c::uuid("probe_id"))
            .col(c::text("spec_sealed"))
            .col(c::int("timeout_ms"))
            .col(c::ts("created_at"))
            .col(c::ts_null("delivered_at"))
            .col(c::ts_null("finished_at"))
            .col(c::json_null("result"))
            .fk("probe_id", "probes", Cascade)
            .index(&["probe_id"]),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["probe_tests"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

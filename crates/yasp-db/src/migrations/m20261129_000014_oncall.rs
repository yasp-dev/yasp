//! On-call rotations: people taking turns, handing over at a set local time, with temporary
//! overrides.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("oncall_rotations")
            .col(c::uuid_pk("id"))
            .col(c::text("name"))
            .col(c::text("timezone"))
            .col(c::json("rule"))
            .col(c::json("members"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at")),
        T::new("oncall_overrides")
            .col(c::uuid_pk("id"))
            .col(c::uuid("rotation_id"))
            .col(c::uuid("user_id"))
            .col(c::ts("starts_at"))
            .col(c::ts("ends_at"))
            .fk("rotation_id", "oncall_rotations", Cascade)
            .fk("user_id", "users", Cascade)
            .index(&["rotation_id"]),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["oncall_rotations", "oncall_overrides"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

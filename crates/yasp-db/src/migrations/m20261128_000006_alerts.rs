//! Alert episodes (one per down period, acknowledgeable) and per-monitor escalation.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, SetNull, T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("alert_episodes")
            .col(c::uuid_pk("id"))
            .col(c::uuid("monitor_id"))
            .col(c::ts("started_at"))
            .col(c::ts_null("acked_at"))
            .col(c::uuid_null("acked_by"))
            .col(c::text_null("acked_via"))
            .col(c::ts_null("escalated_at"))
            .col(c::ts_null("resolved_at"))
            .fk("monitor_id", "monitors", Cascade)
            .fk("acked_by", "users", SetNull)
            .index(&["monitor_id", "resolved_at"]),
        T::new("monitor_escalation")
            .col(c::uuid("monitor_id"))
            .col(c::int("after_s"))
            .col(c::json("channels"))
            .pk(&["monitor_id"])
            .fk("monitor_id", "monitors", Cascade),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["alert_episodes", "monitor_escalation"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

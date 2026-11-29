//! Postmortems (one per incident, published or draft) and recurring maintenance: schedules
//! that create maintenance windows ahead of time, and a record of the windows each created.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("incident_postmortems")
            .col(c::uuid_pk("incident_id"))
            .col(c::text("body_md"))
            .col(c::ts_null("published_at"))
            .col(c::uuid_null("updated_by"))
            .col(c::ts("updated_at"))
            .fk("incident_id", "incidents", Cascade),
        T::new("maintenance_schedules")
            .col(c::uuid_pk("id"))
            .col(c::text("title"))
            .col(c::text_null("message"))
            .col(c::text("timezone"))
            .col(c::json("rule"))
            .col(c::json("components"))
            .col(c::int("lead_days"))
            .col(c::boolean("notify", true))
            .col(c::boolean("enabled", true))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at")),
        T::new("maintenance_occurrences")
            .col(c::uuid("schedule_id"))
            .col(c::ts("starts_at"))
            .col(c::uuid_null("incident_id"))
            .pk(&["schedule_id", "starts_at"])
            .fk("schedule_id", "maintenance_schedules", Cascade),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &[
    "incident_postmortems",
    "maintenance_schedules",
    "maintenance_occurrences",
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

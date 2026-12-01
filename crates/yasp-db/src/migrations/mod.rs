//! Schema migrations, written once with the SeaQuery schema builder so each backend gets
//! correct DDL. Rules: forward-only (no `down`), never edit a released migration, no raw SQL
//! unless it is inside a tested `match backend` block.

use sea_orm_migration::prelude::*;

mod m20261128_000001_meta;
mod m20261128_000002_core;
mod m20261128_000003_subscribers;
mod m20261128_000004_response_time;
mod m20261128_000005_api_tokens;
mod m20261128_000006_alerts;
mod m20261128_000007_sla;
mod m20261128_000008_directory;
mod m20261128_000009_regions;
mod m20261129_000010_layout_order;
mod m20261129_000011_postmortems_recurring;
mod m20261129_000012_subscriber_hooks;
mod m20261129_000013_component_audience;
mod m20261129_000014_oncall;
mod m20261129_000015_access_metrics;
mod m20261129_000016_probe_tests;
mod m20261130_000017_used_once;
mod m20261201_000018_themes;
mod m20261201_000019_theme_notices;

pub(crate) use m20261128_000001_meta::LeaderLease;
pub use m20261128_000002_core::TABLES as CORE_TABLES;
pub use m20261128_000003_subscribers::TABLES as V03_TABLES;

/// Every table, in creation (foreign-key) order. Backup/restore and `migrate-to` use this order.
pub fn all_tables() -> impl Iterator<Item = &'static str> {
    CORE_TABLES
        .iter()
        .chain(V03_TABLES)
        .chain(m20261128_000005_api_tokens::TABLES)
        .chain(m20261128_000006_alerts::TABLES)
        .chain(m20261128_000008_directory::TABLES)
        .chain(m20261129_000011_postmortems_recurring::TABLES)
        .chain(m20261129_000014_oncall::TABLES)
        .chain(m20261129_000015_access_metrics::TABLES)
        .chain(m20261129_000016_probe_tests::TABLES)
        .chain(m20261130_000017_used_once::TABLES)
        .chain(m20261201_000018_themes::TABLES)
        .copied()
}

/// yasp's migrator. The bookkeeping table is `yasp_migrations`.
#[derive(Debug)]
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261128_000001_meta::Migration),
            Box::new(m20261128_000002_core::Migration),
            Box::new(m20261128_000003_subscribers::Migration),
            Box::new(m20261128_000004_response_time::Migration),
            Box::new(m20261128_000005_api_tokens::Migration),
            Box::new(m20261128_000006_alerts::Migration),
            Box::new(m20261128_000007_sla::Migration),
            Box::new(m20261128_000008_directory::Migration),
            Box::new(m20261128_000009_regions::Migration),
            Box::new(m20261129_000010_layout_order::Migration),
            Box::new(m20261129_000011_postmortems_recurring::Migration),
            Box::new(m20261129_000012_subscriber_hooks::Migration),
            Box::new(m20261129_000013_component_audience::Migration),
            Box::new(m20261129_000014_oncall::Migration),
            Box::new(m20261129_000015_access_metrics::Migration),
            Box::new(m20261129_000016_probe_tests::Migration),
            Box::new(m20261130_000017_used_once::Migration),
            Box::new(m20261201_000018_themes::Migration),
            Box::new(m20261201_000019_theme_notices::Migration),
        ]
    }

    fn migration_table_name() -> DynIden {
        "yasp_migrations".into_iden()
    }
}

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
        ]
    }

    fn migration_table_name() -> DynIden {
        "yasp_migrations".into_iden()
    }
}

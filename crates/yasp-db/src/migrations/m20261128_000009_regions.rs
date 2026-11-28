//! Per-component switch for showing each probe region's status and response time publicly.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{c, n};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(n("components"))
                    .add_column(c::boolean("show_regions", false))
                    .to_owned(),
            )
            .await
    }
}

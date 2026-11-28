//! An SLA target per component (hundredths of a percent: 9990 = 99.90%).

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
                    .add_column(c::int_null("sla_target"))
                    .to_owned(),
            )
            .await
    }
}

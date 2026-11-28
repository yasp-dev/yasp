//! Components can show a response-time chart on the public page.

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
                    .add_column(c::boolean("show_response_time", false))
                    .to_owned(),
            )
            .await
    }
}

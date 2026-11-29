//! Subscribers that get updates in Slack, Microsoft Teams or a webhook: the address to post to.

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
                    .table(n("subscribers"))
                    .add_column(c::text_null("hook_url"))
                    .to_owned(),
            )
            .await
    }
}

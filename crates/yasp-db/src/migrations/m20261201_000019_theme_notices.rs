//! A gallery revocation of severity `notice` doesn't stop a theme being used; it's shown to
//! admins as a warning, kept here.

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
                    .table(n("themes"))
                    .add_column(c::text_null("notice"))
                    .to_owned(),
            )
            .await
    }
}

//! Groups and ungrouped components share one order per page, so they can interleave. Before,
//! ungrouped components always came first; this renumbers every page so it looks the same.
//! Data only: no schema change.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        crate::repo::groups::renumber_legacy(manager.get_connection())
            .await
            .map_err(|e| DbErr::Migration(e.to_string()))
    }
}

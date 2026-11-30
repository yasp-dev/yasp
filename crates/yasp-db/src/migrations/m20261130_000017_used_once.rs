//! Things that may be used only once, until they expire: SAML sign-in attempts, so a
//! captured response can't be posted again.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("used_once")
            .col(c::text_pk("key"))
            .col(c::ts("expires_at"))
            .index(&["expires_at"]),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["used_once"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

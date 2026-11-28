//! API tokens: long random secrets for scripts and CI, stored as SHA-256 hashes, with a role,
//! an optional expiry and revocation.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{SetNull, T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("api_tokens")
            .col(c::uuid_pk("id"))
            .col(c::text("name"))
            .col(c::text("token_hash"))
            .col(c::text("prefix"))
            .col(c::text("role"))
            .col(c::uuid_null("created_by"))
            .col(c::ts("created_at"))
            .col(c::ts_null("expires_at"))
            .col(c::ts_null("last_used_at"))
            .col(c::ts_null("revoked_at"))
            .fk("created_by", "users", SetNull)
            .unique(&["token_hash"]),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["api_tokens"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

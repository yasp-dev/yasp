//! Directory sync: the identity-provider groups a user had at their last sign-in, SCIM
//! provisioning (external ids, groups and members pushed by the IdP), used for per-page
//! access groups.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, T, c, n};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("scim_groups")
            .col(c::uuid_pk("id"))
            .col(c::text("display_name"))
            .col(c::text_null("external_id"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .unique(&["display_name"]),
        T::new("scim_group_members")
            .col(c::uuid("group_id"))
            .col(c::uuid("user_id"))
            .pk(&["group_id", "user_id"])
            .fk("group_id", "scim_groups", Cascade)
            .fk("user_id", "users", Cascade)
            .index(&["user_id"]),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["scim_groups", "scim_group_members"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // one column per statement: SQLite can't add several at once
        for col in [
            c::json_null("idp_groups"),
            c::text_null("external_id"),
            c::boolean("scim_managed", false),
        ] {
            manager
                .alter_table(Table::alter().table(n("users")).add_column(col).to_owned())
                .await?;
        }
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

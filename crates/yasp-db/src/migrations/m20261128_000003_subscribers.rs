//! v0.3: subscribers (email and Web Push) with optional component scopes, incident templates,
//! and the page settings for subscriptions.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, T, c, n};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("subscribers")
            .col(c::uuid_pk("id"))
            .col(c::uuid("page_id"))
            .col(c::text("kind"))
            .col(c::text_null("email"))
            .col(c::ts_null("confirmed_at"))
            .col(c::int_default("confirm_sends", 0))
            .col(c::ts_null("last_confirm_sent_at"))
            .col(c::text_null("push_endpoint"))
            .col(c::text_null("push_p256dh"))
            .col(c::text_null("push_auth"))
            .col(c::text("scope"))
            .col(c::text("language"))
            .col(c::int_default("failures", 0))
            .col(c::ts_null("suppressed_at"))
            .col(c::ts_null("last_success_at"))
            .col(c::ts("created_at"))
            .fk("page_id", "pages", Cascade)
            .unique(&["page_id", "email"])
            .unique(&["push_endpoint"])
            .index(&["confirmed_at"]),
        T::new("subscriber_components")
            .col(c::uuid("subscriber_id"))
            .col(c::uuid("component_id"))
            .pk(&["subscriber_id", "component_id"])
            .fk("subscriber_id", "subscribers", Cascade)
            .fk("component_id", "components", Cascade),
        T::new("incident_templates")
            .col(c::uuid_pk("id"))
            .col(c::text("slug"))
            .col(c::text("name"))
            .col(c::text("kind"))
            .col(c::text("title"))
            .col(c::text("body_md"))
            .col(c::text("status"))
            .col(c::text("impact"))
            .col(c::json("component_ids"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .unique(&["slug"]),
    ]
}

/// Tables this migration adds, in creation order.
pub const TABLES: &[&str] = &["subscribers", "subscriber_components", "incident_templates"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        // Whether visitors may subscribe, and the hold before subscriber sends go out.
        manager
            .alter_table(
                Table::alter()
                    .table(n("pages"))
                    .add_column(c::boolean("allow_subscribe", true))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn table_list_matches_definitions() {
        let defined: Vec<&str> = super::tables().iter().map(|t| t.name).collect();
        assert_eq!(defined, super::TABLES);
    }
}

//! Alerts from monitoring tools, email sign-in links, more ways into a private page (viewer
//! emails, a password, allowed networks), header/footer HTML and an email footer per page,
//! public metrics, and anonymous page-view counts.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{Cascade, T, c, n};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn double(col: &str) -> ColumnDef {
    ColumnDef::new(n(col)).double().not_null().to_owned()
}

fn tables() -> Vec<T> {
    vec![
        // alerts a monitoring tool reported firing and hasn't resolved yet
        T::new("alert_firing")
            .col(c::uuid("monitor_id"))
            .col(c::text("key"))
            .col(c::text("title"))
            .col(c::boolean("degraded", false))
            .col(c::ts("started_at"))
            .pk(&["monitor_id", "key"])
            .fk("monitor_id", "monitors", Cascade),
        // one-time sign-in links sent by email (the dashboard, or one private page)
        T::new("email_logins")
            .col(c::uuid_pk("id"))
            .col(c::text("token_hash"))
            .col(c::text("email"))
            .col(c::uuid_null("page_id"))
            .col(c::text("return_to"))
            .col(c::ts("created_at"))
            .col(c::ts("expires_at"))
            .col(c::ts_null("used_at"))
            .fk("page_id", "pages", Cascade)
            .unique(&["token_hash"])
            .index(&["email"]),
        T::new("metrics")
            .col(c::uuid_pk("id"))
            .col(c::uuid("page_id"))
            .col(c::text("name"))
            .col(c::text("unit"))
            .col(c::int_default("decimals", 0))
            .col(c::text("source"))
            .col(c::uuid_null("monitor_id"))
            .col(c::int_default("position", 0))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .fk("page_id", "pages", Cascade)
            .fk("monitor_id", "monitors", Cascade)
            .index(&["page_id"]),
        T::new("metric_points")
            .col(c::uuid("metric_id"))
            .col(c::ts("at"))
            .col(double("value"))
            .pk(&["metric_id", "at"])
            .fk("metric_id", "metrics", Cascade),
        // views per page and hour: no addresses, cookies or visitor ids
        T::new("page_views")
            .col(c::uuid("page_id"))
            .col(c::ts("hour"))
            .col(c::big("views"))
            .pk(&["page_id", "hour"])
            .fk("page_id", "pages", Cascade),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &[
    "alert_firing",
    "email_logins",
    "metrics",
    "metric_points",
    "page_views",
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // one column per statement: SQLite adds only one at a time
        for col in [
            c::json_null("access"),
            c::text_null("header_html"),
            c::text_null("footer_html"),
            c::text_null("email_footer"),
        ] {
            manager
                .alter_table(Table::alter().table(n("pages")).add_column(col).to_owned())
                .await?;
        }
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

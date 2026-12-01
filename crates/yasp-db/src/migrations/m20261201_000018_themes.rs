//! Installed status page themes (theme specification, section 10): uploaded by an admin,
//! validated and rewritten by `yasp-theme`, and stored here with their built files so a
//! backup carries them.

use sea_orm_migration::prelude::*;

use super::m20261128_000002_core::{OnDelete, T, c};

#[derive(DeriveMigrationName)]
pub struct Migration;

fn tables() -> Vec<T> {
    vec![
        T::new("themes")
            .col(c::text_pk("id"))
            .col(c::text("version"))
            .col(c::text("name"))
            .col(c::text("description"))
            .col(c::text("source"))
            .col(c::text("sha256"))
            .col(c::text("manifest"))
            .col(c::json("layout"))
            .col(c::text("css_file"))
            .col(c::uuid_null("installed_by"))
            .col(c::ts("installed_at"))
            .col(c::text_null("revoked")),
        T::new("theme_files")
            .col(c::text("theme_id"))
            .col(c::text("name"))
            .col(c::text("content_type"))
            .col(c::blob("bytes"))
            .pk(&["theme_id", "name"])
            .fk("theme_id", "themes", OnDelete::Cascade),
    ]
}

/// Tables this migration adds.
pub const TABLES: &[&str] = &["themes", "theme_files"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
        Ok(())
    }
}

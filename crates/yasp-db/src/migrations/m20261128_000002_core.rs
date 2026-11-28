//! Core schema for v0.1–v0.2 (plan §6): settings and secrets, users and sessions, probes,
//! monitors and their engine state, components, pages, incidents, and the notification
//! outbox. Subscriber tables arrive with v0.3 in their own migration.
//!
//! Conventions: UUIDv7 primary keys, except `BIGINT` autoincrement on append-only tables. All
//! timestamps are `BIGINT` unix ms; days are `INTEGER yyyymmdd`. Enums are `TEXT`, validated
//! in Rust. JSON columns hold opaque typed blobs and are never queried inside.

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_query::{ForeignKeyCreateStatement, IndexCreateStatement};

#[derive(DeriveMigrationName)]
pub struct Migration;

pub(super) fn n(s: &str) -> Alias {
    Alias::new(s)
}

/// Column builders. Everything is NOT NULL unless the name says `_null`.
pub(super) mod c {
    use super::n;
    use sea_orm_migration::prelude::*;

    pub fn uuid_pk(c: &str) -> ColumnDef {
        ColumnDef::new(n(c))
            .uuid()
            .not_null()
            .primary_key()
            .to_owned()
    }
    pub fn id_pk(c: &str) -> ColumnDef {
        ColumnDef::new(n(c))
            .big_integer()
            .not_null()
            .auto_increment()
            .primary_key()
            .to_owned()
    }
    pub fn uuid(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).uuid().not_null().to_owned()
    }
    pub fn uuid_null(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).uuid().null().to_owned()
    }
    pub fn text(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).text().not_null().to_owned()
    }
    pub fn text_null(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).text().null().to_owned()
    }
    pub fn text_pk(c: &str) -> ColumnDef {
        ColumnDef::new(n(c))
            .text()
            .not_null()
            .primary_key()
            .to_owned()
    }
    /// Unix milliseconds.
    pub fn ts(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).big_integer().not_null().to_owned()
    }
    pub fn ts_null(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).big_integer().null().to_owned()
    }
    pub fn big(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).big_integer().not_null().to_owned()
    }
    pub fn big_null(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).big_integer().null().to_owned()
    }
    pub fn int(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).integer().not_null().to_owned()
    }
    pub fn int_default(c: &str, v: i32) -> ColumnDef {
        ColumnDef::new(n(c))
            .integer()
            .not_null()
            .default(v)
            .to_owned()
    }
    pub fn int_null(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).integer().null().to_owned()
    }
    pub fn boolean(c: &str, default: bool) -> ColumnDef {
        ColumnDef::new(n(c))
            .boolean()
            .not_null()
            .default(default)
            .to_owned()
    }
    pub fn json(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).json_binary().not_null().to_owned()
    }
    pub fn json_null(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).json_binary().null().to_owned()
    }
    pub fn blob(c: &str) -> ColumnDef {
        ColumnDef::new(n(c)).blob().not_null().to_owned()
    }
}

#[derive(Clone, Copy)]
pub(super) enum OnDelete {
    Cascade,
    SetNull,
}

fn fk(
    from: &str,
    col: &str,
    to: &str,
    to_col: &str,
    on_delete: OnDelete,
) -> ForeignKeyCreateStatement {
    ForeignKey::create()
        .name(format!("fk_{from}_{col}"))
        .from(n(from), n(col))
        .to(n(to), n(to_col))
        .on_delete(match on_delete {
            OnDelete::Cascade => ForeignKeyAction::Cascade,
            OnDelete::SetNull => ForeignKeyAction::SetNull,
        })
        .to_owned()
}

fn idx(table: &str, cols: &[&str], unique: bool) -> IndexCreateStatement {
    let mut i = Index::create();
    i.name(format!(
        "{}_{table}_{}",
        if unique { "uq" } else { "idx" },
        cols.join("_")
    ))
    .table(n(table));
    for col in cols {
        i.col(n(col));
    }
    if unique {
        i.unique();
    }
    i.to_owned()
}

/// A table definition: columns, composite primary key, foreign keys and indexes.
pub(super) struct T {
    pub(super) name: &'static str,
    cols: Vec<ColumnDef>,
    pk: Vec<&'static str>,
    fks: Vec<ForeignKeyCreateStatement>,
    indexes: Vec<(Vec<&'static str>, bool)>,
}

impl T {
    pub(super) fn new(name: &'static str) -> Self {
        Self {
            name,
            cols: Vec::new(),
            pk: Vec::new(),
            fks: Vec::new(),
            indexes: Vec::new(),
        }
    }
    pub(super) fn col(mut self, c: ColumnDef) -> Self {
        self.cols.push(c);
        self
    }
    pub(super) fn pk(mut self, cols: &[&'static str]) -> Self {
        self.pk = cols.to_vec();
        self
    }
    pub(super) fn fk(mut self, col: &str, to: &str, on_delete: OnDelete) -> Self {
        self.fks.push(fk(self.name, col, to, "id", on_delete));
        self
    }
    pub(super) fn index(mut self, cols: &[&'static str]) -> Self {
        self.indexes.push((cols.to_vec(), false));
        self
    }
    pub(super) fn unique(mut self, cols: &[&'static str]) -> Self {
        self.indexes.push((cols.to_vec(), true));
        self
    }

    pub(super) async fn create(self, m: &SchemaManager<'_>) -> Result<(), DbErr> {
        let mut t = Table::create();
        t.table(n(self.name));
        for mut c in self.cols {
            t.col(&mut c);
        }
        if !self.pk.is_empty() {
            let mut pk = Index::create();
            for c in &self.pk {
                pk.col(n(c));
            }
            t.primary_key(&mut pk);
        }
        for mut f in self.fks {
            t.foreign_key(&mut f);
        }
        m.create_table(t.to_owned()).await?;
        for (cols, unique) in self.indexes {
            m.create_index(idx(self.name, &cols, unique)).await?;
        }
        Ok(())
    }
}

pub(super) use OnDelete::{Cascade, SetNull};

fn tables() -> Vec<T> {
    vec![
        // --- settings, secrets, identity -------------------------------------------------
        T::new("secrets")
            .col(c::uuid_pk("id"))
            .col(c::text("purpose"))
            .col(c::text("key_id"))
            .col(c::blob("nonce"))
            .col(c::blob("ciphertext"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at")),
        T::new("settings")
            .col(c::text_pk("key"))
            .col(c::json("value"))
            .col(c::uuid_null("secret_id"))
            .col(c::ts("updated_at"))
            .fk("secret_id", "secrets", SetNull),
        T::new("users")
            .col(c::uuid_pk("id"))
            .col(c::text("oidc_issuer"))
            .col(c::text("oidc_subject"))
            .col(c::text_null("email"))
            .col(c::text_null("name"))
            .col(c::text_null("claim_role"))
            .col(c::text_null("local_role"))
            .col(c::boolean("disabled", false))
            .col(c::ts_null("last_login_at"))
            .col(c::ts("created_at"))
            .unique(&["oidc_issuer", "oidc_subject"]),
        T::new("api_clients")
            .col(c::uuid_pk("id"))
            .col(c::text("oidc_client_id"))
            .col(c::text("name"))
            .col(c::text("role"))
            .col(c::ts("created_at"))
            .col(c::ts_null("last_used_at"))
            .unique(&["oidc_client_id"]),
        T::new("audit_log")
            .col(c::id_pk("id"))
            .col(c::ts("at"))
            .col(c::text("actor_kind"))
            .col(c::text_null("actor_id"))
            .col(c::text("action"))
            .col(c::text("entity_type"))
            .col(c::text_null("entity_id"))
            .col(c::json_null("diff"))
            .col(c::text_null("ip"))
            .index(&["at"])
            .index(&["entity_type", "entity_id"]),
        // --- pages and assets (sessions may be scoped to a private page) ------------------
        T::new("assets")
            .col(c::uuid_pk("id"))
            .col(c::text("content_type"))
            .col(c::text("sha256"))
            .col(c::blob("bytes"))
            .col(c::ts("created_at")),
        T::new("pages")
            .col(c::uuid_pk("id"))
            .col(c::text("slug"))
            .col(c::text("name"))
            .col(c::text_null("description"))
            .col(c::text_null("custom_domain"))
            .col(c::boolean("is_default", false))
            .col(c::text("visibility"))
            .col(c::json("allowed_groups"))
            .col(c::text("language"))
            .col(c::text("timezone"))
            .col(c::text("theme"))
            .col(c::json("branding"))
            .col(c::json_null("branding_draft"))
            .col(c::text("robots"))
            .col(c::text_null("email_from"))
            .col(c::text_null("reply_to"))
            .col(c::json("footer_links"))
            .col(c::text_null("custom_css"))
            .col(c::uuid_null("logo_asset"))
            .col(c::uuid_null("favicon_asset"))
            .col(c::uuid_null("og_asset"))
            .col(c::int("hold_seconds"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .fk("logo_asset", "assets", SetNull)
            .fk("favicon_asset", "assets", SetNull)
            .fk("og_asset", "assets", SetNull)
            .unique(&["slug"])
            .unique(&["custom_domain"]),
        T::new("sessions")
            .col(c::text_pk("id_hash"))
            .col(c::uuid("user_id"))
            .col(c::text("role"))
            .col(c::blob("csrf_secret"))
            .col(c::uuid_null("page_id"))
            .col(c::ts("created_at"))
            .col(c::ts("last_seen_at"))
            .col(c::ts("idle_expires_at"))
            .col(c::ts("abs_expires_at"))
            .fk("user_id", "users", Cascade)
            .fk("page_id", "pages", Cascade)
            .index(&["user_id"])
            .index(&["abs_expires_at"]),
        // --- probes and monitors ----------------------------------------------------------
        T::new("probes")
            .col(c::uuid_pk("id"))
            .col(c::text("slug"))
            .col(c::text("name"))
            .col(c::text_null("location"))
            .col(c::text("status"))
            .col(c::text_null("enroll_hash"))
            .col(c::ts_null("enroll_expires_at"))
            .col(c::text_null("cred_hash"))
            .col(c::text_null("cred_prev_hash"))
            .col(c::ts_null("cred_prev_valid_until"))
            .col(c::text_null("version"))
            .col(c::int_null("protocol"))
            .col(c::json("capabilities"))
            .col(c::ts_null("last_seen_at"))
            .col(c::big_null("clock_offset_ms"))
            .col(c::int_null("rtt_ms"))
            .col(
                ColumnDef::new(n("assignment_rev"))
                    .big_integer()
                    .not_null()
                    .default(0)
                    .to_owned(),
            )
            .col(c::json("network_policy"))
            .col(c::boolean("is_local", false))
            .col(c::ts("created_at"))
            .unique(&["slug"])
            .unique(&["enroll_hash"]),
        T::new("monitors")
            .col(c::uuid_pk("id"))
            .col(c::text("slug"))
            .col(c::text("name"))
            .col(c::text("kind"))
            .col(c::json_null("spec"))
            // Sensitive spec values live in `secrets`; this maps a value's place in the spec
            // (e.g. `header:authorization`) to its secret id.
            .col(c::json_null("secret_refs"))
            .col(c::int("interval_s"))
            .col(c::int("timeout_ms"))
            .col(c::int("retries"))
            .col(c::int("retry_interval_s"))
            .col(c::int_null("degraded_ms"))
            .col(c::int("down_after"))
            .col(c::int("up_after"))
            .col(c::int("degraded_after"))
            .col(c::text("quorum"))
            .col(c::boolean("enabled", true))
            .col(c::ts_null("paused_until"))
            .col(c::uuid_null("heartbeat_token_secret_id"))
            // SHA-256 of the heartbeat token, for lookup; the token itself is encrypted.
            .col(c::text_null("heartbeat_token_hash"))
            .col(c::int_null("heartbeat_grace_s"))
            .col(c::int_null("reminder_every_s"))
            .col(c::boolean("alert_degraded", false))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .fk("heartbeat_token_secret_id", "secrets", SetNull)
            .unique(&["slug"])
            .unique(&["heartbeat_token_hash"]),
        T::new("monitor_probes")
            .col(c::uuid("monitor_id"))
            .col(c::uuid("probe_id"))
            .pk(&["monitor_id", "probe_id"])
            .fk("monitor_id", "monitors", Cascade)
            .fk("probe_id", "probes", Cascade)
            .index(&["probe_id"]),
        T::new("alert_channels")
            .col(c::uuid_pk("id"))
            .col(c::text("slug"))
            .col(c::text("name"))
            .col(c::text("kind"))
            .col(c::json("config"))
            .col(c::uuid_null("secret_id"))
            .col(c::boolean("enabled", true))
            .col(c::ts("created_at"))
            .fk("secret_id", "secrets", SetNull)
            .unique(&["slug"]),
        T::new("monitor_channels")
            .col(c::uuid("monitor_id"))
            .col(c::uuid("channel_id"))
            .pk(&["monitor_id", "channel_id"])
            .fk("monitor_id", "monitors", Cascade)
            .fk("channel_id", "alert_channels", Cascade)
            .index(&["channel_id"]),
        // Engine state. `probe_id` has no foreign key: heartbeat monitors use the nil UUID
        // as their single pseudo-probe. The repository removes rows of deleted probes.
        T::new("monitor_probe_state")
            .col(c::uuid("monitor_id"))
            .col(c::uuid("probe_id"))
            .col(c::text("state"))
            .col(c::int_default("streak_down", 0))
            .col(c::int_default("streak_non_down", 0))
            .col(c::int_default("streak_up", 0))
            .col(c::int_default("streak_degraded", 0))
            .col(c::big_null("last_seq"))
            .col(c::ts_null("last_result_at"))
            .col(c::ts("updated_at"))
            .pk(&["monitor_id", "probe_id"])
            .fk("monitor_id", "monitors", Cascade),
        T::new("monitor_state")
            .col(
                ColumnDef::new(n("monitor_id"))
                    .uuid()
                    .not_null()
                    .primary_key()
                    .to_owned(),
            )
            .col(c::text("state"))
            .col(c::ts("since"))
            .col(c::uuid_null("episode_id"))
            .col(c::ts_null("last_alert_at"))
            .fk("monitor_id", "monitors", Cascade),
        T::new("monitor_state_intervals")
            .col(c::id_pk("id"))
            .col(c::uuid("monitor_id"))
            .col(c::text("state"))
            .col(c::ts("start_at"))
            .col(c::ts_null("end_at"))
            .fk("monitor_id", "monitors", Cascade)
            .index(&["monitor_id", "start_at"]),
        T::new("check_results")
            .col(c::id_pk("id"))
            .col(c::uuid("monitor_id"))
            .col(c::uuid_null("probe_id"))
            .col(c::big_null("seq"))
            .col(c::ts("started_at"))
            .col(c::ts("received_at"))
            .col(c::int("duration_ms"))
            .col(c::text("outcome"))
            .col(c::text_null("error_kind"))
            .col(c::text_null("message"))
            .col(c::int_null("http_status"))
            .col(c::ts_null("cert_expires_at"))
            .col(c::boolean("late", false))
            .fk("monitor_id", "monitors", Cascade)
            .fk("probe_id", "probes", SetNull)
            .unique(&["probe_id", "seq"])
            .index(&["monitor_id", "started_at"]),
        // `probe_id` is the nil UUID for the all-probes aggregate row.
        T::new("monitor_daily")
            .col(c::uuid("monitor_id"))
            .col(c::int("day"))
            .col(c::uuid("probe_id"))
            .col(c::int("runs"))
            .col(c::int("up"))
            .col(c::int("degraded"))
            .col(c::int("down"))
            .col(c::int("inconclusive"))
            .col(c::int_null("p50_ms"))
            .col(c::int_null("p95_ms"))
            .col(c::int_null("max_ms"))
            .pk(&["monitor_id", "day", "probe_id"])
            .fk("monitor_id", "monitors", Cascade),
        // --- components -------------------------------------------------------------------
        T::new("components")
            .col(c::uuid_pk("id"))
            .col(c::text("slug"))
            .col(c::text("name"))
            .col(c::text_null("description"))
            .col(c::text("combine"))
            .col(c::text("auto_incident"))
            .col(c::boolean("show_uptime", true))
            .col(c::int_null("visible_from_day"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .unique(&["slug"]),
        T::new("component_monitors")
            .col(c::uuid("component_id"))
            .col(c::uuid("monitor_id"))
            .col(c::text("down_as"))
            .pk(&["component_id", "monitor_id"])
            .fk("component_id", "components", Cascade)
            .fk("monitor_id", "monitors", Cascade)
            .index(&["monitor_id"]),
        T::new("component_status")
            .col(
                ColumnDef::new(n("component_id"))
                    .uuid()
                    .not_null()
                    .primary_key()
                    .to_owned(),
            )
            .col(c::text("status"))
            .col(c::text("source"))
            .col(c::ts("since"))
            .col(c::text("auto_status"))
            .fk("component_id", "components", Cascade),
        // `status` NULL records a "no data" gap.
        T::new("component_status_intervals")
            .col(c::id_pk("id"))
            .col(c::uuid("component_id"))
            .col(c::text_null("status"))
            .col(c::text_null("source"))
            .col(c::ts("start_at"))
            .col(c::ts_null("end_at"))
            .fk("component_id", "components", Cascade)
            .index(&["component_id", "start_at"]),
        T::new("component_overrides")
            .col(c::uuid_pk("id"))
            .col(c::uuid("component_id"))
            .col(c::text("status"))
            .col(c::text_null("reason"))
            .col(c::uuid_null("created_by"))
            .col(c::ts("created_at"))
            .col(c::ts_null("expires_at"))
            .col(c::ts_null("cleared_at"))
            .col(c::uuid_null("cleared_by"))
            .fk("component_id", "components", Cascade)
            .fk("created_by", "users", SetNull)
            .fk("cleared_by", "users", SetNull)
            .index(&["component_id"]),
        T::new("component_groups")
            .col(c::uuid_pk("id"))
            .col(c::uuid("page_id"))
            .col(c::text("name"))
            .col(c::text_null("description"))
            .col(c::int("position"))
            .col(c::boolean("collapsed_default", false))
            .fk("page_id", "pages", Cascade)
            .index(&["page_id"]),
        T::new("page_components")
            .col(c::uuid("page_id"))
            .col(c::uuid("component_id"))
            .col(c::uuid_null("group_id"))
            .col(c::int("position"))
            .pk(&["page_id", "component_id"])
            .fk("page_id", "pages", Cascade)
            .fk("component_id", "components", Cascade)
            .fk("group_id", "component_groups", SetNull)
            .index(&["component_id"]),
        // --- incidents and maintenance ----------------------------------------------------
        T::new("incidents")
            .col(c::uuid_pk("id"))
            .col(c::text("kind"))
            .col(c::text("title"))
            .col(c::text("status"))
            .col(c::text("impact"))
            .col(c::ts_null("started_at"))
            .col(c::ts_null("resolved_at"))
            .col(c::ts_null("scheduled_start"))
            .col(c::ts_null("scheduled_end"))
            .col(c::boolean("auto_start", true))
            .col(c::boolean("auto_complete", true))
            .col(c::ts_null("published_at"))
            .col(c::text("source"))
            .col(c::boolean("human_edited", false))
            .col(c::boolean("backfilled", false))
            .col(c::uuid_null("created_by"))
            .col(c::ts("created_at"))
            .col(c::ts("updated_at"))
            .fk("created_by", "users", SetNull)
            .index(&["kind", "status"])
            .index(&["created_at"]),
        T::new("incident_pages")
            .col(c::uuid("incident_id"))
            .col(c::uuid("page_id"))
            .pk(&["incident_id", "page_id"])
            .fk("incident_id", "incidents", Cascade)
            .fk("page_id", "pages", Cascade)
            .index(&["page_id"]),
        T::new("incident_components")
            .col(c::uuid("incident_id"))
            .col(c::uuid("component_id"))
            .col(c::text_null("current_status"))
            .pk(&["incident_id", "component_id"])
            .fk("incident_id", "incidents", Cascade)
            .fk("component_id", "components", Cascade)
            .index(&["component_id"]),
        T::new("incident_updates")
            .col(c::uuid_pk("id"))
            .col(c::uuid("incident_id"))
            .col(c::text("status"))
            .col(c::text("body_md"))
            .col(c::ts("display_at"))
            .col(c::boolean("notify", true))
            .col(c::uuid_null("created_by"))
            .col(c::ts("created_at"))
            .col(c::ts_null("edited_at"))
            .col(c::ts_null("deleted_at"))
            .fk("incident_id", "incidents", Cascade)
            .fk("created_by", "users", SetNull)
            .index(&["incident_id", "display_at"]),
        T::new("incident_update_components")
            .col(c::uuid("update_id"))
            .col(c::uuid("component_id"))
            .col(c::text("status"))
            .pk(&["update_id", "component_id"])
            .fk("update_id", "incident_updates", Cascade)
            .fk("component_id", "components", Cascade)
            .index(&["component_id"]),
        // --- notification outbox ----------------------------------------------------------
        T::new("events")
            .col(c::id_pk("id"))
            .col(c::text("kind"))
            .col(c::json("payload"))
            .col(c::uuid_null("incident_id"))
            .col(c::uuid_null("monitor_id"))
            .col(c::boolean("notify_subscribers", false))
            .col(c::ts("created_at"))
            .col(c::ts_null("fanned_out_at"))
            .col(c::int_null("recipients_count"))
            .fk("incident_id", "incidents", SetNull)
            .fk("monitor_id", "monitors", SetNull)
            .index(&["fanned_out_at"]),
        T::new("deliveries")
            .col(c::id_pk("id"))
            .col(c::big("event_id"))
            .col(c::text("target_kind"))
            .col(c::uuid("target_id"))
            .col(c::text("transport"))
            .col(c::text("status"))
            .col(c::int_default("attempts", 0))
            .col(c::ts("run_at"))
            .col(c::ts_null("locked_until"))
            .col(c::text_null("last_error"))
            .col(c::int_null("response_code"))
            .col(c::ts_null("sent_at"))
            .col(c::ts("created_at"))
            .fk("event_id", "events", Cascade)
            .unique(&["event_id", "target_kind", "target_id", "transport"])
            .index(&["status", "transport", "run_at"]),
    ]
}

/// Table names in creation (foreign-key) order. Backup/restore and `migrate-to` use this order.
pub const TABLES: &[&str] = &[
    "secrets",
    "settings",
    "users",
    "api_clients",
    "audit_log",
    "assets",
    "pages",
    "sessions",
    "probes",
    "monitors",
    "monitor_probes",
    "alert_channels",
    "monitor_channels",
    "monitor_probe_state",
    "monitor_state",
    "monitor_state_intervals",
    "check_results",
    "monitor_daily",
    "components",
    "component_monitors",
    "component_status",
    "component_status_intervals",
    "component_overrides",
    "component_groups",
    "page_components",
    "incidents",
    "incident_pages",
    "incident_components",
    "incident_updates",
    "incident_update_components",
    "events",
    "deliveries",
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for t in tables() {
            t.create(manager).await?;
        }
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

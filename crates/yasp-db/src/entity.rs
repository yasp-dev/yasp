//! SeaORM entities for the tables the repositories use. Each one mirrors its table in
//! `migrations::m20261128_000002_core`. The repository tests write and read every column,
//! which keeps the two in step. Entities are crate-private; callers use the domain types in
//! [`crate::repo`].

#![allow(missing_docs, clippy::all)]

macro_rules! entity {
    ($module:ident, $table:literal, { $($body:tt)* }) => {
        pub(crate) mod $module {
            use sea_orm::entity::prelude::*;

            #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
            #[sea_orm(table_name = $table)]
            pub struct Model { $($body)* }

            #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
            pub enum Relation {}

            impl ActiveModelBehavior for ActiveModel {}
        }
    };
}

entity!(probes, "probes", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub location: Option<String>,
    pub status: String,
    pub enroll_hash: Option<String>,
    pub enroll_expires_at: Option<i64>,
    pub cred_hash: Option<String>,
    pub cred_prev_hash: Option<String>,
    pub cred_prev_valid_until: Option<i64>,
    pub version: Option<String>,
    pub protocol: Option<i32>,
    pub capabilities: Json,
    pub last_seen_at: Option<i64>,
    pub clock_offset_ms: Option<i64>,
    pub rtt_ms: Option<i32>,
    pub assignment_rev: i64,
    pub network_policy: Json,
    pub is_local: bool,
    pub created_at: i64,
});

entity!(monitors, "monitors", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub spec: Option<Json>,
    pub secret_refs: Option<Json>,
    pub interval_s: i32,
    pub timeout_ms: i32,
    pub retries: i32,
    pub retry_interval_s: i32,
    pub degraded_ms: Option<i32>,
    pub down_after: i32,
    pub up_after: i32,
    pub degraded_after: i32,
    pub quorum: String,
    pub enabled: bool,
    pub paused_until: Option<i64>,
    pub heartbeat_token_secret_id: Option<Uuid>,
    pub heartbeat_token_hash: Option<String>,
    pub heartbeat_grace_s: Option<i32>,
    pub reminder_every_s: Option<i32>,
    pub alert_degraded: bool,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(monitor_probes, "monitor_probes", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub probe_id: Uuid,
});

entity!(components, "components", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub combine: String,
    pub auto_incident: String,
    pub show_uptime: bool,
    pub show_response_time: bool,
    pub sla_target: Option<i32>,
    pub visible_from_day: Option<i32>,
    pub created_at: i64,
    pub updated_at: i64,
    pub show_regions: bool,
    pub audience: Option<Json>,
});

entity!(component_monitors, "component_monitors", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub component_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    pub down_as: String,
});

entity!(monitor_probe_state, "monitor_probe_state", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub probe_id: Uuid,
    pub state: String,
    pub streak_down: i32,
    pub streak_non_down: i32,
    pub streak_up: i32,
    pub streak_degraded: i32,
    pub last_seq: Option<i64>,
    pub last_result_at: Option<i64>,
    pub updated_at: i64,
});

entity!(monitor_state, "monitor_state", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    pub state: String,
    pub since: i64,
    pub episode_id: Option<Uuid>,
    pub last_alert_at: Option<i64>,
});

entity!(monitor_state_intervals, "monitor_state_intervals", {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub monitor_id: Uuid,
    pub state: String,
    pub start_at: i64,
    pub end_at: Option<i64>,
});

entity!(component_status, "component_status", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub component_id: Uuid,
    pub status: String,
    pub source: String,
    pub since: i64,
    pub auto_status: String,
});

entity!(component_status_intervals, "component_status_intervals", {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub component_id: Uuid,
    pub status: Option<String>,
    pub source: Option<String>,
    pub start_at: i64,
    pub end_at: Option<i64>,
});

entity!(check_results, "check_results", {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub monitor_id: Uuid,
    pub probe_id: Option<Uuid>,
    pub seq: Option<i64>,
    pub started_at: i64,
    pub received_at: i64,
    pub duration_ms: i32,
    pub outcome: String,
    pub error_kind: Option<String>,
    pub message: Option<String>,
    pub http_status: Option<i32>,
    pub cert_expires_at: Option<i64>,
    pub late: bool,
});

entity!(events, "events", {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub kind: String,
    pub payload: Json,
    pub incident_id: Option<Uuid>,
    pub monitor_id: Option<Uuid>,
    pub notify_subscribers: bool,
    pub created_at: i64,
    pub fanned_out_at: Option<i64>,
    pub recipients_count: Option<i32>,
});

entity!(secrets, "secrets", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub purpose: String,
    pub key_id: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(meta, "meta", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    pub value: String,
});

entity!(users, "users", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub oidc_issuer: String,
    pub oidc_subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub claim_role: Option<String>,
    pub local_role: Option<String>,
    pub disabled: bool,
    pub last_login_at: Option<i64>,
    pub created_at: i64,
    pub idp_groups: Option<Json>,
    pub external_id: Option<String>,
    pub scim_managed: bool,
});

entity!(scim_groups, "scim_groups", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub display_name: String,
    pub external_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(scim_group_members, "scim_group_members", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub group_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
});

entity!(sessions, "sessions", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id_hash: String,
    pub user_id: Uuid,
    pub role: String,
    pub csrf_secret: Vec<u8>,
    pub page_id: Option<Uuid>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub idle_expires_at: i64,
    pub abs_expires_at: i64,
});

entity!(component_overrides, "component_overrides", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub component_id: Uuid,
    pub status: String,
    pub reason: Option<String>,
    pub created_by: Option<Uuid>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub cleared_at: Option<i64>,
    pub cleared_by: Option<Uuid>,
});

entity!(incidents, "incidents", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub impact: String,
    pub started_at: Option<i64>,
    pub resolved_at: Option<i64>,
    pub scheduled_start: Option<i64>,
    pub scheduled_end: Option<i64>,
    pub auto_start: bool,
    pub auto_complete: bool,
    pub published_at: Option<i64>,
    pub source: String,
    pub human_edited: bool,
    pub backfilled: bool,
    pub created_by: Option<Uuid>,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(incident_components, "incident_components", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub incident_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub component_id: Uuid,
    pub current_status: Option<String>,
});

entity!(pages, "pages", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub custom_domain: Option<String>,
    pub is_default: bool,
    pub visibility: String,
    pub allowed_groups: Json,
    pub language: String,
    pub timezone: String,
    pub theme: String,
    pub branding: Json,
    pub branding_draft: Option<Json>,
    pub robots: String,
    pub email_from: Option<String>,
    pub reply_to: Option<String>,
    pub footer_links: Json,
    pub custom_css: Option<String>,
    pub logo_asset: Option<Uuid>,
    pub favicon_asset: Option<Uuid>,
    pub og_asset: Option<Uuid>,
    pub hold_seconds: i32,
    pub created_at: i64,
    pub updated_at: i64,
    pub allow_subscribe: bool,
    pub access: Option<Json>,
    pub header_html: Option<String>,
    pub footer_html: Option<String>,
    pub email_footer: Option<String>,
});

entity!(alert_firing, "alert_firing", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    pub title: String,
    pub degraded: bool,
    pub started_at: i64,
});

entity!(email_logins, "email_logins", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub token_hash: String,
    pub email: String,
    pub page_id: Option<Uuid>,
    pub return_to: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
});

entity!(metrics, "metrics", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub page_id: Uuid,
    pub name: String,
    pub unit: String,
    pub decimals: i32,
    pub source: String,
    pub monitor_id: Option<Uuid>,
    pub position: i32,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(metric_points, "metric_points", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub metric_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub at: i64,
    pub value: f64,
});

entity!(probe_tests, "probe_tests", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub probe_id: Uuid,
    pub spec_sealed: String,
    pub timeout_ms: i32,
    pub created_at: i64,
    pub delivered_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub result: Option<Json>,
});

entity!(page_views, "page_views", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub page_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub hour: i64,
    pub views: i64,
});

entity!(subscribers, "subscribers", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub page_id: Uuid,
    pub kind: String,
    pub email: Option<String>,
    pub confirmed_at: Option<i64>,
    pub confirm_sends: i32,
    pub last_confirm_sent_at: Option<i64>,
    pub push_endpoint: Option<String>,
    pub push_p256dh: Option<String>,
    pub push_auth: Option<String>,
    pub hook_url: Option<String>,
    pub scope: String,
    pub language: String,
    pub failures: i32,
    pub suppressed_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub created_at: i64,
});

entity!(subscriber_components, "subscriber_components", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub subscriber_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub component_id: Uuid,
});

entity!(incident_templates, "incident_templates", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub title: String,
    pub body_md: String,
    pub status: String,
    pub impact: String,
    pub component_ids: Json,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(incident_updates, "incident_updates", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub incident_id: Uuid,
    pub status: String,
    pub body_md: String,
    pub display_at: i64,
    pub notify: bool,
    pub created_by: Option<Uuid>,
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub deleted_at: Option<i64>,
});

entity!(incident_update_components, "incident_update_components", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub update_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub component_id: Uuid,
    pub status: String,
});

entity!(alert_channels, "alert_channels", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub config: Json,
    pub secret_id: Option<Uuid>,
    pub enabled: bool,
    pub created_at: i64,
});

entity!(monitor_channels, "monitor_channels", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub channel_id: Uuid,
});

entity!(settings, "settings", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    pub value: Json,
    pub secret_id: Option<Uuid>,
    pub updated_at: i64,
});

entity!(deliveries, "deliveries", {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub event_id: i64,
    pub target_kind: String,
    pub target_id: Uuid,
    pub transport: String,
    pub status: String,
    pub attempts: i32,
    pub run_at: i64,
    pub locked_until: Option<i64>,
    pub last_error: Option<String>,
    pub response_code: Option<i32>,
    pub sent_at: Option<i64>,
    pub created_at: i64,
});

entity!(assets, "assets", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub content_type: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
    pub created_at: i64,
});

entity!(component_groups, "component_groups", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub page_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub position: i32,
    pub collapsed_default: bool,
});

entity!(page_components, "page_components", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub page_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub component_id: Uuid,
    pub group_id: Option<Uuid>,
    pub position: i32,
});

entity!(audit_log, "audit_log", {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub at: i64,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub entity_type: String,
    pub entity_id: Option<String>,
    pub diff: Option<Json>,
    pub ip: Option<String>,
});

entity!(api_tokens, "api_tokens", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    pub token_hash: String,
    pub prefix: String,
    pub role: String,
    pub created_by: Option<Uuid>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
});

entity!(alert_episodes, "alert_episodes", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub monitor_id: Uuid,
    pub started_at: i64,
    pub acked_at: Option<i64>,
    pub acked_by: Option<Uuid>,
    pub acked_via: Option<String>,
    pub escalated_at: Option<i64>,
    pub resolved_at: Option<i64>,
});

entity!(monitor_escalation, "monitor_escalation", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub monitor_id: Uuid,
    pub after_s: i32,
    pub channels: Json,
});

entity!(incident_postmortems, "incident_postmortems", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub incident_id: Uuid,
    pub body_md: String,
    pub published_at: Option<i64>,
    pub updated_by: Option<Uuid>,
    pub updated_at: i64,
});

entity!(maintenance_schedules, "maintenance_schedules", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub title: String,
    pub message: Option<String>,
    pub timezone: String,
    pub rule: Json,
    pub components: Json,
    pub lead_days: i32,
    pub notify: bool,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(maintenance_occurrences, "maintenance_occurrences", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub schedule_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub starts_at: i64,
    pub incident_id: Option<Uuid>,
});

entity!(oncall_rotations, "oncall_rotations", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    pub timezone: String,
    pub rule: Json,
    pub members: Json,
    pub created_at: i64,
    pub updated_at: i64,
});

entity!(oncall_overrides, "oncall_overrides", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub rotation_id: Uuid,
    pub user_id: Uuid,
    pub starts_at: i64,
    pub ends_at: i64,
});

entity!(themes, "themes", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub source: String,
    pub sha256: String,
    pub manifest: String,
    pub layout: Json,
    pub css_file: String,
    pub installed_by: Option<Uuid>,
    pub installed_at: i64,
    pub revoked: Option<String>,
    pub notice: Option<String>,
});

entity!(theme_files, "theme_files", {
    #[sea_orm(primary_key, auto_increment = false)]
    pub theme_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub name: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
});

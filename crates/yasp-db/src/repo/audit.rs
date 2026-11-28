//! The audit log: who changed what, when, from where. Dashboard changes are recorded by a
//! middleware (so new routes are covered without extra code), API and CLI changes by their
//! handlers, and automatic actions (auto-incidents) by the engine as `system`.
//!
//! Secrets never enter the log: field values whose names look secret are dropped before
//! recording.

use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use yasp_model::UnixMs;

use crate::Result;
use crate::entity::audit_log as a;

/// Who acted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorKind {
    /// A signed-in dashboard user (`actor_id` is the user id).
    User,
    /// An API token (`actor_id` is the token id).
    Api,
    /// The command line on the server.
    Cli,
    /// yasp itself (auto-incidents, schedules).
    System,
    /// A directory sync (SCIM).
    Scim,
}

impl ActorKind {
    /// Stored string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Api => "api",
            Self::Cli => "cli",
            Self::System => "system",
            Self::Scim => "scim",
        }
    }
}

/// An entry to record.
#[derive(Clone, Debug, PartialEq)]
pub struct NewEntry {
    /// Who.
    pub actor_kind: ActorKind,
    /// User or token id.
    pub actor_id: Option<String>,
    /// What, as `entity.verb` (`monitor.delete`).
    pub action: String,
    /// Kind of thing changed (`monitor`).
    pub entity_type: String,
    /// Its id, when known.
    pub entity_id: Option<String>,
    /// Submitted values (secrets removed), or other detail.
    pub detail: Option<serde_json::Value>,
    /// Client address.
    pub ip: Option<String>,
}

/// A recorded entry.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// Id (monotonic).
    pub id: i64,
    /// When.
    pub at: UnixMs,
    /// Who.
    pub actor_kind: String,
    /// User or token id.
    pub actor_id: Option<String>,
    /// What.
    pub action: String,
    /// Kind of thing.
    pub entity_type: String,
    /// Its id.
    pub entity_id: Option<String>,
    /// Detail.
    pub detail: Option<serde_json::Value>,
    /// Client address.
    pub ip: Option<String>,
}

/// Whether a field name looks like it holds a secret.
#[must_use]
pub fn is_secret_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["password", "secret", "token", "key", "auth", "credential"]
        .iter()
        .any(|w| n.contains(w))
}

/// Records an entry.
///
/// # Errors
/// Database errors.
pub async fn record<C: ConnectionTrait>(db: &C, e: NewEntry, now: UnixMs) -> Result<i64> {
    let m = a::ActiveModel {
        id: sea_orm::NotSet,
        at: Set(now),
        actor_kind: Set(e.actor_kind.as_str().to_owned()),
        actor_id: Set(e.actor_id),
        action: Set(e.action),
        entity_type: Set(e.entity_type),
        entity_id: Set(e.entity_id),
        diff: Set(e.detail),
        ip: Set(e.ip),
    }
    .insert(db)
    .await?;
    Ok(m.id)
}

/// What to show.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// Only this actor id.
    pub actor_id: Option<String>,
    /// Only this kind of thing.
    pub entity_type: Option<String>,
    /// Only this thing.
    pub entity_id: Option<String>,
    /// Text in the action.
    pub text: Option<String>,
    /// Entries older than this id (paging).
    pub before: Option<i64>,
    /// Not before this time.
    pub since: Option<UnixMs>,
}

/// Entries matching `f`, newest first.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C, f: &Filter, limit: u64) -> Result<Vec<Entry>> {
    let mut q = a::Entity::find();
    if let Some(v) = &f.actor_id {
        q = q.filter(a::Column::ActorId.eq(v.clone()));
    }
    if let Some(v) = &f.entity_type {
        q = q.filter(a::Column::EntityType.eq(v.clone()));
    }
    if let Some(v) = &f.entity_id {
        q = q.filter(a::Column::EntityId.eq(v.clone()));
    }
    if let Some(t) = f.text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        let like = format!("%{}%", t.to_lowercase().replace(['%', '_'], ""));
        q = q.filter(
            Condition::any()
                .add(a::Column::Action.like(like.clone()))
                .add(a::Column::EntityId.like(like)),
        );
    }
    if let Some(b) = f.before {
        q = q.filter(a::Column::Id.lt(b));
    }
    if let Some(s) = f.since {
        q = q.filter(a::Column::At.gte(s));
    }
    Ok(q.order_by_desc(a::Column::Id)
        .limit(limit)
        .all(db)
        .await?
        .into_iter()
        .map(|m| Entry {
            id: m.id,
            at: m.at,
            actor_kind: m.actor_kind,
            actor_id: m.actor_id,
            action: m.action,
            entity_type: m.entity_type,
            entity_id: m.entity_id,
            detail: m.diff,
            ip: m.ip,
        })
        .collect())
}

/// Deletes entries older than `before`. Returns how many.
///
/// # Errors
/// Database errors.
pub async fn purge_before<C: ConnectionTrait>(db: &C, before: UnixMs) -> Result<u64> {
    Ok(a::Entity::delete_many()
        .filter(a::Column::At.lt(before))
        .exec(db)
        .await?
        .rows_affected)
}

#[cfg(test)]
mod tests {
    #[test]
    fn secret_names() {
        for n in [
            "password",
            "secret_header_value",
            "api_token",
            "clear_password",
            "AUTH",
        ] {
            assert!(super::is_secret_field(n), "{n}");
        }
        for n in ["name", "url", "status", "body"] {
            assert!(!super::is_secret_field(n), "{n}");
        }
    }
}

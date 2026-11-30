//! Subscribers: email addresses with double opt-in, Web Push endpoints, and
//! Slack, Microsoft Teams or webhook addresses (confirmed by a link posted to them first, so
//! the form can't be used to spam a channel someone doesn't control).
//!
//! A subscriber follows the whole page, or only some components. Email subscribers start
//! pending and become confirmed through the emailed link; push subscribers are confirmed by
//! the browser's permission prompt. Confirmation mails are capped at three per address per
//! day, so the form can't be used to flood someone's inbox. Unconfirmed addresses are purged
//! after 48 hours; three permanent delivery failures in a row suppress a subscriber.

use std::collections::HashMap;

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;
use yasp_model::{ComponentId, PageId, UnixMs};

use super::{Db, widen};
use crate::entity::{subscriber_components as sc, subscribers as s};
use crate::{Error, Result};

const T: &str = "subscribers";
/// Confirmation (or "already subscribed") mails allowed per address per window.
pub const CONFIRM_CAP: u32 = 3;
/// The window for [`CONFIRM_CAP`].
pub const CONFIRM_WINDOW_MS: i64 = 24 * 3_600_000;
/// How long an unconfirmed address is kept.
pub const PENDING_TTL_MS: i64 = 48 * 3_600_000;
/// Permanent failures in a row that suppress a subscriber.
pub const SUPPRESS_AFTER: u32 = 3;

/// How a subscriber gets updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An email address.
    Email,
    /// A browser push subscription.
    Push,
    /// A Slack incoming webhook.
    Slack,
    /// A Microsoft Teams (Workflows) webhook.
    Teams,
    /// Any HTTPS endpoint, sent JSON.
    Webhook,
}

impl Kind {
    /// Stored string, also the delivery transport.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Push => "push",
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Webhook => "webhook",
        }
    }
}

/// A browser push subscription (RFC 8030 endpoint plus RFC 8291 keys, base64url).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushKeys {
    /// Push service URL.
    pub endpoint: String,
    /// Client public key (P-256, uncompressed, base64url).
    pub p256dh: String,
    /// Client auth secret (base64url).
    pub auth: String,
}

/// A subscriber.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscriber {
    /// Id.
    pub id: Uuid,
    /// The page it follows.
    pub page_id: PageId,
    /// Email or push.
    pub kind: Kind,
    /// Address, for email subscribers.
    pub email: Option<String>,
    /// Push subscription, for push subscribers.
    pub push: Option<PushKeys>,
    /// Where Slack, Teams and webhook subscribers are posted.
    pub hook_url: Option<String>,
    /// When the address was confirmed (push: when subscribed).
    pub confirmed_at: Option<UnixMs>,
    /// Followed components; empty means the whole page.
    pub components: Vec<ComponentId>,
    /// Permanent failures in a row.
    pub failures: u32,
    /// Set after too many permanent failures; nothing is sent while set.
    pub suppressed_at: Option<UnixMs>,
    /// Last successful delivery.
    pub last_success_at: Option<UnixMs>,
    /// Created.
    pub created_at: UnixMs,
}

fn decode(m: s::Model, components: Vec<ComponentId>) -> Result<Subscriber> {
    let kind = match m.kind.as_str() {
        "email" => Kind::Email,
        "push" => Kind::Push,
        "slack" => Kind::Slack,
        "teams" => Kind::Teams,
        "webhook" => Kind::Webhook,
        other => {
            return Err(Error::Corrupt {
                table: T,
                column: "kind",
                value: other.to_owned(),
            });
        }
    };
    let push = match (m.push_endpoint, m.push_p256dh, m.push_auth) {
        (Some(endpoint), Some(p256dh), Some(auth)) => Some(PushKeys {
            endpoint,
            p256dh,
            auth,
        }),
        _ => None,
    };
    Ok(Subscriber {
        id: m.id,
        page_id: m.page_id.into(),
        kind,
        email: m.email,
        push,
        hook_url: m.hook_url,
        confirmed_at: m.confirmed_at,
        components,
        failures: widen(T, "failures", m.failures)?,
        suppressed_at: m.suppressed_at,
        last_success_at: m.last_success_at,
        created_at: m.created_at,
    })
}

async fn components_of<C: ConnectionTrait>(
    db: &C,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<ComponentId>>> {
    let mut out: HashMap<Uuid, Vec<ComponentId>> = HashMap::new();
    if ids.is_empty() {
        return Ok(out);
    }
    for chunk in ids.chunks(500) {
        for r in sc::Entity::find()
            .filter(sc::Column::SubscriberId.is_in(chunk.iter().copied()))
            .all(db)
            .await?
        {
            out.entry(r.subscriber_id)
                .or_default()
                .push(r.component_id.into());
        }
    }
    Ok(out)
}

async fn hydrate<C: ConnectionTrait>(db: &C, rows: Vec<s::Model>) -> Result<Vec<Subscriber>> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut comps = components_of(db, &ids).await?;
    rows.into_iter()
        .map(|r| {
            let c = comps.remove(&r.id).unwrap_or_default();
            decode(r, c)
        })
        .collect()
}

/// Lower-cased and trimmed, if it looks like a deliverable address.
#[must_use]
pub fn normalize_email(raw: &str) -> Option<String> {
    let e = raw.trim().to_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok = !local.is_empty()
        && e.len() <= 254
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !e
            .chars()
            .any(|c| c.is_whitespace() || c == '<' || c == '>' || c == ',');
    ok.then_some(e)
}

async fn set_components_on<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    components: &[ComponentId],
) -> Result<()> {
    sc::Entity::delete_many()
        .filter(sc::Column::SubscriberId.eq(id))
        .exec(db)
        .await?;
    if !components.is_empty() {
        let mut seen = std::collections::HashSet::new();
        let rows: Vec<sc::ActiveModel> = components
            .iter()
            .filter(|c| seen.insert(**c))
            .map(|c| sc::ActiveModel {
                subscriber_id: Set(id),
                component_id: Set(c.uuid()),
            })
            .collect();
        sc::Entity::insert_many(rows)
            .exec_without_returning(db)
            .await?;
    }
    s::Entity::update_many()
        .col_expr(
            s::Column::Scope,
            Expr::value(if components.is_empty() {
                "page"
            } else {
                "components"
            }),
        )
        .filter(s::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

/// What [`subscribe_email`] decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subscribed {
    /// New or still pending: send the confirmation mail.
    Confirm(Subscriber),
    /// Already confirmed: send a "you're already subscribed" mail with the manage link.
    Already(Subscriber),
    /// Too many mails to this address today; send nothing (the visitor sees the same page).
    Capped,
}

impl Kind {
    /// The kinds that post to an address.
    #[must_use]
    pub const fn is_hook(self) -> bool {
        matches!(self, Self::Slack | Self::Teams | Self::Webhook)
    }
}

/// Checks a Slack, Teams or webhook address: HTTPS, and for Slack and Teams their own webhook
/// hosts. (Where it resolves is checked when posting, under the network policy.)
///
/// # Errors
/// [`Error::Invalid`] with a reason a visitor can act on.
pub fn validate_hook_url(kind: Kind, raw: &str) -> Result<String> {
    let bad = |reason: &str| Error::Invalid {
        field: "hook_url",
        reason: reason.into(),
    };
    let url = url::Url::parse(raw.trim())
        .map_err(|_| bad("enter the full address, starting with https://"))?;
    if url.scheme() != "https" || url.host_str().is_none() || raw.len() > 2048 {
        return Err(bad("enter the full address, starting with https://"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("the address can't contain a user name or password"));
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    match kind {
        Kind::Slack if host != "hooks.slack.com" => Err(bad(
            "a Slack incoming webhook address starts with https://hooks.slack.com/",
        )),
        Kind::Teams
            if !(host.ends_with(".webhook.office.com")
                || host.ends_with(".logic.azure.com")
                || host.ends_with(".powerplatform.com")
                || host.ends_with(".powerautomate.com")) =>
        {
            Err(bad(
                "use the address of a Teams Workflows webhook (Workflows, then \"Post to a channel when a webhook request is received\")",
            ))
        }
        Kind::Email | Kind::Push => Err(bad("not an address kind")),
        _ => Ok(url.to_string()),
    }
}

/// Starts a Slack, Teams or webhook subscription, or re-sends the confirmation for an existing
/// one (capped like email confirmations).
///
/// # Errors
/// [`Error::Invalid`] for a bad address or kind, or database errors.
pub async fn subscribe_hook<C: Db>(
    db: &C,
    page: PageId,
    kind: Kind,
    raw_url: &str,
    components: &[ComponentId],
    language: &str,
    now: UnixMs,
) -> Result<Subscribed> {
    let url = validate_hook_url(kind, raw_url)?;
    let txn = db.begin().await?;
    let existing = s::Entity::find()
        .filter(s::Column::PageId.eq(page.uuid()))
        .filter(s::Column::HookUrl.eq(url.clone()))
        .one(&txn)
        .await?;
    let out = match existing {
        None => {
            let id = Uuid::now_v7();
            s::ActiveModel {
                id: Set(id),
                page_id: Set(page.uuid()),
                kind: Set(kind.as_str().into()),
                email: Set(None),
                confirmed_at: Set(None),
                confirm_sends: Set(1),
                last_confirm_sent_at: Set(Some(now)),
                push_endpoint: Set(None),
                push_p256dh: Set(None),
                push_auth: Set(None),
                hook_url: Set(Some(url)),
                scope: Set("page".into()),
                language: Set(language.to_owned()),
                failures: Set(0),
                suppressed_at: Set(None),
                last_success_at: Set(None),
                created_at: Set(now),
            }
            .insert(&txn)
            .await?;
            set_components_on(&txn, id, components).await?;
            Subscribed::Confirm(get(&txn, id).await?.ok_or(Error::NotFound("subscriber"))?)
        }
        Some(m) => {
            let in_window = m
                .last_confirm_sent_at
                .is_some_and(|t| now - t < CONFIRM_WINDOW_MS);
            let sends: u32 = widen(T, "confirm_sends", m.confirm_sends)?;
            if in_window && sends >= CONFIRM_CAP {
                Subscribed::Capped
            } else {
                let confirmed = m.confirmed_at.is_some();
                let id = m.id;
                let mut am: s::ActiveModel = m.into();
                am.confirm_sends =
                    Set(i32::try_from(if in_window { sends + 1 } else { 1 }).unwrap_or(i32::MAX));
                am.last_confirm_sent_at = Set(Some(now));
                am.update(&txn).await?;
                if !confirmed {
                    set_components_on(&txn, id, components).await?;
                }
                let sub = get(&txn, id).await?.ok_or(Error::NotFound("subscriber"))?;
                if confirmed {
                    Subscribed::Already(sub)
                } else {
                    Subscribed::Confirm(sub)
                }
            }
        }
    };
    txn.commit().await?;
    Ok(out)
}

/// Starts an email subscription (or re-sends the confirmation), counting toward the cap.
///
/// # Errors
/// [`Error::Invalid`] for a bad address, or database errors.
pub async fn subscribe_email<C: Db>(
    db: &C,
    page: PageId,
    raw_email: &str,
    components: &[ComponentId],
    language: &str,
    now: UnixMs,
) -> Result<Subscribed> {
    let Some(email) = normalize_email(raw_email) else {
        return Err(Error::Invalid {
            field: "email",
            reason: "enter an email address like you@example.com".into(),
        });
    };
    let txn = db.begin().await?;
    let existing = s::Entity::find()
        .filter(s::Column::PageId.eq(page.uuid()))
        .filter(s::Column::Email.eq(email.clone()))
        .one(&txn)
        .await?;
    let out = match existing {
        None => {
            let id = Uuid::now_v7();
            s::ActiveModel {
                id: Set(id),
                page_id: Set(page.uuid()),
                kind: Set("email".into()),
                email: Set(Some(email)),
                confirmed_at: Set(None),
                confirm_sends: Set(1),
                last_confirm_sent_at: Set(Some(now)),
                push_endpoint: Set(None),
                push_p256dh: Set(None),
                push_auth: Set(None),
                hook_url: Set(None),
                scope: Set("page".into()),
                language: Set(language.to_owned()),
                failures: Set(0),
                suppressed_at: Set(None),
                last_success_at: Set(None),
                created_at: Set(now),
            }
            .insert(&txn)
            .await?;
            set_components_on(&txn, id, components).await?;
            Subscribed::Confirm(get(&txn, id).await?.ok_or(Error::NotFound("subscriber"))?)
        }
        Some(m) => {
            let in_window = m
                .last_confirm_sent_at
                .is_some_and(|t| now - t < CONFIRM_WINDOW_MS);
            let sends: u32 = widen(T, "confirm_sends", m.confirm_sends)?;
            if in_window && sends >= CONFIRM_CAP {
                Subscribed::Capped
            } else {
                let next = if in_window { sends + 1 } else { 1 };
                let confirmed = m.confirmed_at.is_some();
                let id = m.id;
                let mut am: s::ActiveModel = m.into();
                am.confirm_sends = Set(i32::try_from(next).unwrap_or(i32::MAX));
                am.last_confirm_sent_at = Set(Some(now));
                am.update(&txn).await?;
                if !confirmed {
                    // a pending address may change what it asked for
                    set_components_on(&txn, id, components).await?;
                }
                let sub = get(&txn, id).await?.ok_or(Error::NotFound("subscriber"))?;
                if confirmed {
                    Subscribed::Already(sub)
                } else {
                    Subscribed::Confirm(sub)
                }
            }
        }
    };
    txn.commit().await?;
    Ok(out)
}

/// What importing one address did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Imported {
    /// Added, already confirmed.
    Confirmed,
    /// Added, waiting for the person to confirm (send them the confirmation mail).
    Pending(Uuid),
    /// The address already subscribes to this page; left as it was.
    Exists,
    /// Not an email address.
    Invalid,
}

/// Imports one email subscriber, e.g. from another status page service's export.
/// `confirmed`: they already opted in there, so they get updates straight away; otherwise
/// they're pending until they confirm.
///
/// # Errors
/// Database errors.
pub async fn import_email<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    raw_email: &str,
    components: &[ComponentId],
    confirmed: bool,
    language: &str,
    now: UnixMs,
) -> Result<Imported> {
    let Some(email) = normalize_email(raw_email) else {
        return Ok(Imported::Invalid);
    };
    if s::Entity::find()
        .filter(s::Column::PageId.eq(page.uuid()))
        .filter(s::Column::Email.eq(email.clone()))
        .one(db)
        .await?
        .is_some()
    {
        return Ok(Imported::Exists);
    }
    let id = Uuid::now_v7();
    s::ActiveModel {
        id: Set(id),
        page_id: Set(page.uuid()),
        kind: Set("email".into()),
        email: Set(Some(email)),
        confirmed_at: Set(confirmed.then_some(now)),
        confirm_sends: Set(i32::from(!confirmed)),
        last_confirm_sent_at: Set((!confirmed).then_some(now)),
        push_endpoint: Set(None),
        push_p256dh: Set(None),
        push_auth: Set(None),
        hook_url: Set(None),
        scope: Set(if components.is_empty() {
            "page"
        } else {
            "components"
        }
        .into()),
        language: Set(language.to_owned()),
        failures: Set(0),
        suppressed_at: Set(None),
        last_success_at: Set(None),
        created_at: Set(now),
    }
    .insert(db)
    .await?;
    set_components_on(db, id, components).await?;
    Ok(if confirmed {
        Imported::Confirmed
    } else {
        Imported::Pending(id)
    })
}

/// Confirms an email subscriber. Returns it, or `None` if it no longer exists.
///
/// # Errors
/// Database errors.
pub async fn confirm<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    now: UnixMs,
) -> Result<Option<Subscriber>> {
    s::Entity::update_many()
        .col_expr(s::Column::ConfirmedAt, Expr::value(now))
        .filter(s::Column::Id.eq(id))
        .filter(s::Column::ConfirmedAt.is_null())
        .exec(db)
        .await?;
    get(db, id).await
}

/// Whether a push endpoint is on a public domain name, as every browser push service is.
/// Address literals and local names are refused: an address never reaches the resolver's
/// private-address check.
#[must_use]
pub fn push_host_ok(endpoint: &str) -> bool {
    let Ok(u) = url::Url::parse(endpoint) else {
        return false;
    };
    match u.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d.contains('.')
                && !d.ends_with(".local")
                && !d.ends_with(".internal")
                && !d.ends_with(".localhost")
                && d != "localhost"
        }
        _ => false,
    }
}

/// Adds or refreshes a push subscription; push subscribers are confirmed right away.
///
/// Anyone can subscribe, so the endpoint must look like a push service's (see
/// [`push_host_ok`]); names that resolve to private addresses are refused by the network
/// policy when sending.
///
/// # Errors
/// [`Error::Invalid`] for a malformed subscription, or database errors.
pub async fn upsert_push<C: Db>(
    db: &C,
    page: PageId,
    keys: &PushKeys,
    components: &[ComponentId],
    language: &str,
    now: UnixMs,
) -> Result<Subscriber> {
    let ok = keys.endpoint.starts_with("https://")
        && push_host_ok(&keys.endpoint)
        && keys.endpoint.len() <= 2048
        && (40..=200).contains(&keys.p256dh.len())
        && (8..=64).contains(&keys.auth.len());
    if !ok {
        return Err(Error::Invalid {
            field: "subscription",
            reason: "not a valid push subscription".into(),
        });
    }
    let txn = db.begin().await?;
    let existing = s::Entity::find()
        .filter(s::Column::PushEndpoint.eq(keys.endpoint.clone()))
        .one(&txn)
        .await?;
    let id = match existing {
        Some(m) => {
            let id = m.id;
            let mut am: s::ActiveModel = m.into();
            am.page_id = Set(page.uuid());
            am.push_p256dh = Set(Some(keys.p256dh.clone()));
            am.push_auth = Set(Some(keys.auth.clone()));
            am.failures = Set(0);
            am.suppressed_at = Set(None);
            am.update(&txn).await?;
            id
        }
        None => {
            let id = Uuid::now_v7();
            s::ActiveModel {
                id: Set(id),
                page_id: Set(page.uuid()),
                kind: Set("push".into()),
                email: Set(None),
                confirmed_at: Set(Some(now)),
                confirm_sends: Set(0),
                last_confirm_sent_at: Set(None),
                push_endpoint: Set(Some(keys.endpoint.clone())),
                push_p256dh: Set(Some(keys.p256dh.clone())),
                push_auth: Set(Some(keys.auth.clone())),
                hook_url: Set(None),
                scope: Set("page".into()),
                language: Set(language.to_owned()),
                failures: Set(0),
                suppressed_at: Set(None),
                last_success_at: Set(None),
                created_at: Set(now),
            }
            .insert(&txn)
            .await?;
            id
        }
    };
    set_components_on(&txn, id, components).await?;
    let sub = get(&txn, id).await?.ok_or(Error::NotFound("subscriber"))?;
    txn.commit().await?;
    Ok(sub)
}

/// Removes the push subscriber with this endpoint. Returns whether one existed.
///
/// # Errors
/// Database errors.
pub async fn delete_push<C: ConnectionTrait>(db: &C, endpoint: &str) -> Result<bool> {
    Ok(s::Entity::delete_many()
        .filter(s::Column::PushEndpoint.eq(endpoint))
        .exec(db)
        .await?
        .rows_affected
        > 0)
}

/// One subscriber.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Subscriber>> {
    let Some(m) = s::Entity::find_by_id(id).one(db).await? else {
        return Ok(None);
    };
    Ok(hydrate(db, vec![m]).await?.pop())
}

/// Follows these components (empty: the whole page).
///
/// # Errors
/// Database errors.
pub async fn set_components<C: Db>(db: &C, id: Uuid, components: &[ComponentId]) -> Result<()> {
    let txn = db.begin().await?;
    set_components_on(&txn, id, components).await?;
    txn.commit().await?;
    Ok(())
}

/// Deletes a subscriber and its data. Returns whether it existed.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(s::Entity::delete_by_id(id).exec(db).await?.rows_affected > 0)
}

/// Confirmed, unsuppressed subscribers of `page` who follow at least one of `components`
/// (or the whole page). An event without components reaches everyone.
///
/// # Errors
/// Database errors.
pub async fn recipients<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    components: &[ComponentId],
) -> Result<Vec<(Uuid, Kind)>> {
    let rows = s::Entity::find()
        .filter(s::Column::PageId.eq(page.uuid()))
        .filter(s::Column::ConfirmedAt.is_not_null())
        .filter(s::Column::SuppressedAt.is_null())
        .order_by_asc(s::Column::Id)
        .all(db)
        .await?;
    let scoped: Vec<Uuid> = rows
        .iter()
        .filter(|r| r.scope == "components")
        .map(|r| r.id)
        .collect();
    let follows = components_of(db, &scoped).await?;
    Ok(rows
        .into_iter()
        .filter(|r| {
            r.scope != "components"
                || components.is_empty()
                || follows
                    .get(&r.id)
                    .is_some_and(|f| f.iter().any(|c| components.contains(c)))
        })
        .map(|r| {
            (
                r.id,
                if r.kind == "push" {
                    Kind::Push
                } else {
                    Kind::Email
                },
            )
        })
        .collect())
}

/// Records a delivered message: clears the failure streak.
///
/// # Errors
/// Database errors.
pub async fn record_success<C: ConnectionTrait>(db: &C, id: Uuid, now: UnixMs) -> Result<()> {
    s::Entity::update_many()
        .col_expr(s::Column::Failures, Expr::value(0))
        .col_expr(s::Column::LastSuccessAt, Expr::value(now))
        .filter(s::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

/// Records a permanent failure; suppresses the subscriber after [`SUPPRESS_AFTER`] in a row.
/// Returns whether it is now suppressed.
///
/// # Errors
/// Database errors.
pub async fn record_failure<C: ConnectionTrait>(db: &C, id: Uuid, now: UnixMs) -> Result<bool> {
    let Some(m) = s::Entity::find_by_id(id).one(db).await? else {
        return Ok(false);
    };
    let failures = m.failures.saturating_add(1);
    let suppress = u32::try_from(failures).unwrap_or(u32::MAX) >= SUPPRESS_AFTER;
    let mut am: s::ActiveModel = m.into();
    am.failures = Set(failures);
    if suppress {
        am.suppressed_at = Set(Some(now));
    }
    am.update(db).await?;
    Ok(suppress)
}

/// Lifts a suppression (an editor fixed the address or the mail server).
///
/// # Errors
/// Database errors.
pub async fn unsuppress<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<()> {
    s::Entity::update_many()
        .col_expr(s::Column::SuppressedAt, Expr::value(Option::<i64>::None))
        .col_expr(s::Column::Failures, Expr::value(0))
        .filter(s::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

/// Deletes addresses that were never confirmed within [`PENDING_TTL_MS`]. Returns how many.
///
/// # Errors
/// Database errors.
pub async fn purge_unconfirmed<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<u64> {
    Ok(s::Entity::delete_many()
        .filter(s::Column::ConfirmedAt.is_null())
        .filter(s::Column::CreatedAt.lt(now - PENDING_TTL_MS))
        .exec(db)
        .await?
        .rows_affected)
}

/// Subscriber counts for one page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Confirmed email subscribers (not suppressed).
    pub email: u64,
    /// Email addresses waiting for confirmation.
    pub pending: u64,
    /// Browser push subscribers (not suppressed).
    pub push: u64,
    /// Suppressed after repeated failures.
    pub suppressed: u64,
}

/// Counts subscribers of `page`.
///
/// # Errors
/// Database errors.
pub async fn counts<C: ConnectionTrait>(db: &C, page: PageId) -> Result<Counts> {
    let base = || s::Entity::find().filter(s::Column::PageId.eq(page.uuid()));
    Ok(Counts {
        email: base()
            .filter(s::Column::Kind.eq("email"))
            .filter(s::Column::ConfirmedAt.is_not_null())
            .filter(s::Column::SuppressedAt.is_null())
            .count(db)
            .await?,
        pending: base()
            .filter(s::Column::Kind.eq("email"))
            .filter(s::Column::ConfirmedAt.is_null())
            .count(db)
            .await?,
        push: base()
            .filter(s::Column::Kind.eq("push"))
            .filter(s::Column::SuppressedAt.is_null())
            .count(db)
            .await?,
        suppressed: base()
            .filter(s::Column::SuppressedAt.is_not_null())
            .count(db)
            .await?,
    })
}

/// Subscribers of `page`, newest first, optionally filtered by an address fragment.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    query: Option<&str>,
    limit: u64,
    offset: u64,
) -> Result<Vec<Subscriber>> {
    let mut q = s::Entity::find().filter(s::Column::PageId.eq(page.uuid()));
    if let Some(text) = query.map(str::trim).filter(|t| !t.is_empty()) {
        let like = format!("%{}%", text.to_lowercase().replace(['%', '_'], ""));
        q = q.filter(
            Condition::any()
                .add(s::Column::Email.like(like.clone()))
                .add(s::Column::PushEndpoint.like(like)),
        );
    }
    let rows = q
        .order_by_desc(s::Column::CreatedAt)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await?;
    hydrate(db, rows).await
}

/// Every subscription of one email address (any page), for privacy requests.
///
/// # Errors
/// Database errors.
pub async fn find_by_email<C: ConnectionTrait>(db: &C, email: &str) -> Result<Vec<Subscriber>> {
    let Some(e) = normalize_email(email) else {
        return Ok(Vec::new());
    };
    let rows = s::Entity::find()
        .filter(s::Column::Email.eq(e))
        .all(db)
        .await?;
    hydrate(db, rows).await
}

#[cfg(test)]
mod tests {
    use super::{normalize_email, push_host_ok};

    #[test]
    fn push_endpoints_must_be_on_public_names() {
        assert!(push_host_ok("https://fcm.googleapis.com/fcm/send/abc"));
        assert!(push_host_ok(
            "https://updates.push.services.mozilla.com/wpush/v2/x"
        ));
        for bad in [
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://10.0.0.5/x",
            "https://localhost/x",
            "https://printer.local/x",
            "https://metadata.google.internal/x",
            "https://intranet/x",
            "not a url",
        ] {
            assert!(!push_host_ok(bad), "{bad}");
        }
    }

    #[test]
    fn emails_are_normalized_and_checked() {
        assert_eq!(
            normalize_email("  Ann@Example.COM "),
            Some("ann@example.com".into())
        );
        assert_eq!(normalize_email("ann@example"), None);
        assert_eq!(normalize_email("@example.com"), None);
        assert_eq!(normalize_email("a b@example.com"), None);
        assert_eq!(normalize_email("a@example.com, b@example.com"), None);
        assert_eq!(normalize_email("a@.example.com"), None);
    }
}

//! Monitors and their probe assignments.

use std::collections::{BTreeMap, BTreeSet};

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, IntoActiveModel,
    QueryFilter, QueryOrder,
};
use uuid::Uuid;
use yasp_crypto::Keyring;
use yasp_model::{
    CheckSpec, MonitorId, MonitorKind, ProbeId, Quorum, Schedule, Thresholds, UnixMs,
};
use zeroize::Zeroize;

use super::{
    Db, from_json, narrow, parse, probes, secrets, to_json, validate_name, validate_slug, widen,
};
use crate::entity::{monitor_probe_state, monitor_probes, monitors};
use crate::{Error, Result, conflict};

const T: &str = "monitors";

/// Everything an editor sets on a monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorDef {
    /// Stable identifier.
    pub slug: String,
    /// Display name (internal only; never shown on public pages).
    pub name: String,
    /// Kind.
    pub kind: MonitorKind,
    /// What probes run. `None` exactly for heartbeat monitors.
    pub spec: Option<CheckSpec>,
    /// Run schedule. For heartbeats, `interval_s` is the expected ping period.
    pub schedule: Schedule,
    /// Damping thresholds.
    pub thresholds: Thresholds,
    /// Multi-probe agreement.
    pub quorum: Quorum,
    /// Disabled monitors don't run and are `unknown`.
    pub enabled: bool,
    /// Paused until this time.
    pub paused_until: Option<UnixMs>,
    /// Heartbeat grace on top of the period.
    pub heartbeat_grace_s: Option<u32>,
    /// Repeat the down alert this often while down.
    pub reminder_every_s: Option<u32>,
    /// Alert on degraded too.
    pub alert_degraded: bool,
}

impl MonitorDef {
    /// A monitor of `spec`'s kind with default schedule, thresholds and quorum.
    #[must_use]
    pub fn new(slug: impl Into<String>, name: impl Into<String>, spec: CheckSpec) -> Self {
        Self {
            slug: slug.into(),
            name: name.into(),
            kind: spec.kind(),
            spec: Some(spec),
            schedule: Schedule::default(),
            thresholds: Thresholds::default(),
            quorum: Quorum::default(),
            enabled: true,
            paused_until: None,
            heartbeat_grace_s: None,
            reminder_every_s: None,
            alert_degraded: false,
        }
    }

    /// A heartbeat monitor expecting a ping every `period_s`.
    #[must_use]
    pub fn heartbeat(slug: impl Into<String>, name: impl Into<String>, period_s: u32) -> Self {
        Self {
            slug: slug.into(),
            name: name.into(),
            kind: MonitorKind::Heartbeat,
            spec: None,
            schedule: Schedule {
                interval_s: period_s,
                ..Schedule::default()
            },
            thresholds: Thresholds::HEARTBEAT,
            quorum: Quorum::Any,
            enabled: true,
            paused_until: None,
            heartbeat_grace_s: Some(60),
            reminder_every_s: None,
            alert_degraded: false,
        }
    }

    /// A monitor whose state comes from a monitoring tool's alerts (posted to its alert URL).
    #[must_use]
    pub fn alerts(slug: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind: MonitorKind::Alerts,
            heartbeat_grace_s: None,
            ..Self::heartbeat(slug, name, 3_600)
        }
    }

    /// Checks the definition as a whole.
    ///
    /// # Errors
    /// [`Error::Invalid`] naming the first bad field.
    pub fn validate(&self) -> Result<()> {
        validate_slug(&self.slug)?;
        validate_name(&self.name)?;
        match (&self.spec, self.kind) {
            (None, k) if k.is_push() => {}
            (Some(_), k) if k.is_push() => {
                return Err(invalid(
                    "spec",
                    "heartbeat and alert monitors have no check spec",
                ));
            }
            (None, _) => return Err(invalid("spec", "required")),
            (Some(spec), kind) if spec.kind() != kind => {
                return Err(invalid("spec", "does not match the monitor kind"));
            }
            (Some(spec), _) => {
                spec.validate()?;
                if let CheckSpec::Http(h) = spec {
                    let mut seen = BTreeSet::new();
                    for hd in h.headers.iter().filter(|h| h.sensitive) {
                        if !seen.insert(ref_key(&hd.name)) {
                            return Err(invalid(
                                "headers",
                                "a sensitive header may appear only once",
                            ));
                        }
                    }
                }
            }
        }
        if self.kind == MonitorKind::Alerts {
            // nothing runs: alerts arrive when the tool sends them
        } else if self.kind == MonitorKind::Heartbeat {
            // Only the period matters; timeouts and retries don't apply to pings.
            let period = self.schedule.interval_s;
            if !(Schedule::MIN_INTERVAL_S..=Schedule::MAX_HEARTBEAT_S).contains(&period) {
                return Err(invalid(
                    "interval_s",
                    "heartbeat period must be 10 s to 1 week",
                ));
            }
        } else {
            self.schedule.validate()?;
        }
        self.thresholds.validate()?;
        if self.reminder_every_s.is_some_and(|r| r < 15 * 60) {
            return Err(invalid("reminder_every_s", "must be at least 15 minutes"));
        }
        Ok(())
    }
}

fn invalid(field: &'static str, reason: &str) -> Error {
    Error::Invalid {
        field,
        reason: reason.to_owned(),
    }
}

/// A stored monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Monitor {
    /// Id.
    pub id: MonitorId,
    /// Definition.
    pub def: MonitorDef,
    /// Created.
    pub created_at: UnixMs,
    /// Last changed.
    pub updated_at: UnixMs,
}

fn encode(
    id: MonitorId,
    def: &MonitorDef,
    refs: &Refs,
    created_at: UnixMs,
    updated_at: UnixMs,
) -> Result<monitors::Model> {
    let s = &def.schedule;
    let t = &def.thresholds;
    Ok(monitors::Model {
        id: id.uuid(),
        slug: def.slug.clone(),
        name: def.name.clone(),
        kind: def.kind.as_str().to_owned(),
        spec: def.spec.as_ref().map(|s| to_json("spec", s)).transpose()?,
        secret_refs: if refs.is_empty() {
            None
        } else {
            Some(to_json("secret_refs", refs)?)
        },
        interval_s: narrow("interval_s", s.interval_s)?,
        timeout_ms: narrow("timeout_ms", s.timeout_ms)?,
        retries: i32::from(s.retries),
        retry_interval_s: i32::from(s.retry_interval_s),
        degraded_ms: s
            .degraded_ms
            .map(|d| narrow("degraded_ms", d))
            .transpose()?,
        down_after: i32::from(t.down_after),
        up_after: i32::from(t.up_after),
        degraded_after: i32::from(t.degraded_after),
        quorum: def.quorum.to_string(),
        enabled: def.enabled,
        paused_until: def.paused_until,
        heartbeat_token_secret_id: None,
        heartbeat_token_hash: None,
        heartbeat_grace_s: def
            .heartbeat_grace_s
            .map(|g| narrow("heartbeat_grace_s", g))
            .transpose()?,
        reminder_every_s: def
            .reminder_every_s
            .map(|r| narrow("reminder_every_s", r))
            .transpose()?,
        alert_degraded: def.alert_degraded,
        created_at,
        updated_at,
    })
}

fn decode(m: monitors::Model) -> Result<Monitor> {
    let w = |col: &'static str, v: i32| -> Result<u32> { widen(T, col, v) };
    let def = MonitorDef {
        kind: parse(T, "kind", &m.kind)?,
        spec: m.spec.map(|s| from_json(T, "spec", s)).transpose()?,
        schedule: Schedule {
            interval_s: w("interval_s", m.interval_s)?,
            timeout_ms: w("timeout_ms", m.timeout_ms)?,
            retries: widen(T, "retries", m.retries)?,
            retry_interval_s: widen(T, "retry_interval_s", m.retry_interval_s)?,
            degraded_ms: m.degraded_ms.map(|d| w("degraded_ms", d)).transpose()?,
        },
        thresholds: Thresholds {
            down_after: widen(T, "down_after", m.down_after)?,
            up_after: widen(T, "up_after", m.up_after)?,
            degraded_after: widen(T, "degraded_after", m.degraded_after)?,
        },
        quorum: parse(T, "quorum", &m.quorum)?,
        heartbeat_grace_s: m
            .heartbeat_grace_s
            .map(|g| w("heartbeat_grace_s", g))
            .transpose()?,
        reminder_every_s: m
            .reminder_every_s
            .map(|r| w("reminder_every_s", r))
            .transpose()?,
        slug: m.slug,
        name: m.name,
        enabled: m.enabled,
        paused_until: m.paused_until,
        alert_degraded: m.alert_degraded,
    };
    Ok(Monitor {
        id: m.id.into(),
        def,
        created_at: m.created_at,
        updated_at: m.updated_at,
    })
}

/// Where sensitive spec values live: `header:<lowercase name>` → secret id.
type Refs = BTreeMap<String, Uuid>;

fn ref_key(header: &str) -> String {
    format!("header:{}", header.to_ascii_lowercase())
}

fn load_refs(m: &monitors::Model) -> Result<Refs> {
    m.secret_refs
        .clone()
        .map(|r| from_json(T, "secret_refs", r))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Moves sensitive values out of `spec` into `secrets`, leaving them blank in the spec.
/// A blank sensitive value means "keep the stored one". Returns the new references and the
/// ids of secrets that are no longer referenced.
async fn store_sensitive<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    spec: &mut Option<CheckSpec>,
    old: &Refs,
    now: UnixMs,
) -> Result<(Refs, Vec<Uuid>)> {
    let mut refs = Refs::new();
    if let Some(CheckSpec::Http(h)) = spec {
        for hd in h.headers.iter_mut().filter(|h| h.sensitive) {
            let key = ref_key(&hd.name);
            let id = match (hd.value.is_empty(), old.get(&key)) {
                (true, Some(id)) => *id,
                (true, None) => {
                    return Err(Error::Invalid {
                        field: "headers",
                        reason: format!("{} needs a value", hd.name),
                    });
                }
                (false, Some(id)) => {
                    secrets::replace(db, keyring, *id, hd.value.as_bytes(), now).await?;
                    *id
                }
                (false, None) => {
                    secrets::put(db, keyring, "monitor.header", hd.value.as_bytes(), now).await?
                }
            };
            hd.value.zeroize();
            refs.insert(key, id);
        }
    }
    let stale = old
        .iter()
        .filter(|(k, _)| !refs.contains_key(*k))
        .map(|(_, id)| *id)
        .collect();
    Ok((refs, stale))
}

/// Creates a monitor. Sensitive header values are encrypted with `keyring` and stored
/// separately; the returned definition has them blanked.
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] on a taken slug, or a database error.
pub async fn create<C: Db>(
    db: &C,
    keyring: &Keyring,
    mut def: MonitorDef,
    now: UnixMs,
) -> Result<Monitor> {
    def.validate()?;
    let txn = crate::migrate::begin_write(db).await?;
    let (refs, _) = store_sensitive(&txn, keyring, &mut def.spec, &Refs::new(), now).await?;
    let saved = encode(MonitorId::new(), &def, &refs, now, now)?
        .into_active_model()
        .reset_all()
        .insert(&txn)
        .await
        .map_err(conflict(&format!("monitor {:?}", def.slug)))?;
    if def.kind.is_push() {
        install_heartbeat_token(&txn, keyring, saved.id.into(), def.kind, None, now).await?;
    }
    txn.commit().await?;
    decode(saved)
}

/// Prefix of heartbeat tokens, so leaked URLs are recognisable.
pub const HEARTBEAT_TOKEN_PREFIX: &str = "hb_";
/// Prefix of alert-receiver tokens.
pub const ALERTS_TOKEN_PREFIX: &str = "al_";

async fn install_heartbeat_token<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    id: MonitorId,
    kind: MonitorKind,
    old_secret: Option<Uuid>,
    now: UnixMs,
) -> Result<String> {
    let bytes = yasp_crypto::token::random_bytes::<16>().map_err(Error::Crypto)?;
    let prefix = if kind == MonitorKind::Alerts {
        ALERTS_TOKEN_PREFIX
    } else {
        HEARTBEAT_TOKEN_PREFIX
    };
    let token = format!(
        "{prefix}{}",
        data_encoding::BASE32_NOPAD
            .encode(&bytes)
            .to_ascii_lowercase()
    );
    let secret = match old_secret {
        Some(s) => {
            secrets::replace(db, keyring, s, token.as_bytes(), now).await?;
            s
        }
        None => {
            secrets::put(
                db,
                keyring,
                "monitor.heartbeat_token",
                token.as_bytes(),
                now,
            )
            .await?
        }
    };
    monitors::Entity::update_many()
        .col_expr(
            monitors::Column::HeartbeatTokenSecretId,
            sea_orm::sea_query::Expr::value(secret),
        )
        .col_expr(
            monitors::Column::HeartbeatTokenHash,
            sea_orm::sea_query::Expr::value(yasp_crypto::token::sha256_hex(token.as_bytes())),
        )
        .filter(monitors::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(token)
}

/// The heartbeat token of a heartbeat monitor (decrypted, for showing the ping URL).
///
/// # Errors
/// [`Error::NotFound`], crypto or database errors.
pub async fn heartbeat_token<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    id: MonitorId,
) -> Result<String> {
    let row = monitors::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .ok_or(Error::NotFound("monitor"))?;
    let secret = row
        .heartbeat_token_secret_id
        .ok_or(Error::NotFound("heartbeat token"))?;
    let plain = secrets::get(db, keyring, secret).await?;
    String::from_utf8(plain.to_vec()).map_err(|_| Error::Corrupt {
        table: "secrets",
        column: "ciphertext",
        value: "heartbeat token is not UTF-8".into(),
    })
}

/// Replaces a heartbeat monitor's token; the old ping URL stops working at once.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] for other kinds, crypto or database errors.
pub async fn rotate_heartbeat_token<C: Db>(
    db: &C,
    keyring: &Keyring,
    id: MonitorId,
    now: UnixMs,
) -> Result<String> {
    let txn = crate::migrate::begin_write(db).await?;
    let row = monitors::Entity::find_by_id(id.uuid())
        .one(&txn)
        .await?
        .ok_or(Error::NotFound("monitor"))?;
    let kind: MonitorKind = row
        .kind
        .parse()
        .map_err(|_| invalid("kind", "unknown monitor kind"))?;
    if !kind.is_push() {
        return Err(invalid(
            "kind",
            "only heartbeat and alert monitors have tokens",
        ));
    }
    let token =
        install_heartbeat_token(&txn, keyring, id, kind, row.heartbeat_token_secret_id, now)
            .await?;
    txn.commit().await?;
    Ok(token)
}

/// The heartbeat monitor a ping token belongs to.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn find_by_heartbeat_token<C: ConnectionTrait>(
    db: &C,
    token: &str,
) -> Result<Option<Monitor>> {
    if !token.starts_with(HEARTBEAT_TOKEN_PREFIX) && !token.starts_with(ALERTS_TOKEN_PREFIX) {
        return Ok(None);
    }
    monitors::Entity::find()
        .filter(
            monitors::Column::HeartbeatTokenHash
                .eq(yasp_crypto::token::sha256_hex(token.as_bytes())),
        )
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// The monitor's spec with sensitive values decrypted, for sending to probes. Keep the
/// result in memory only.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Crypto`], or database errors.
pub async fn reveal<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    id: MonitorId,
) -> Result<Option<CheckSpec>> {
    let row = monitors::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .ok_or(Error::NotFound("monitor"))?;
    let refs = load_refs(&row)?;
    let mut spec: Option<CheckSpec> = row.spec.map(|s| from_json(T, "spec", s)).transpose()?;
    if let Some(CheckSpec::Http(h)) = &mut spec {
        for hd in h.headers.iter_mut().filter(|h| h.sensitive) {
            let secret = refs.get(&ref_key(&hd.name)).ok_or_else(|| Error::Corrupt {
                table: T,
                column: "secret_refs",
                value: format!("no secret for header {}", hd.name),
            })?;
            let plain = secrets::get(db, keyring, *secret).await?;
            hd.value = String::from_utf8(plain.to_vec()).map_err(|_| Error::Corrupt {
                table: "secrets",
                column: "ciphertext",
                value: "header value is not UTF-8".into(),
            })?;
        }
    }
    Ok(spec)
}

/// One monitor.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get<C: ConnectionTrait>(db: &C, id: MonitorId) -> Result<Option<Monitor>> {
    monitors::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// One monitor by slug.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get_by_slug<C: ConnectionTrait>(db: &C, slug: &str) -> Result<Option<Monitor>> {
    monitors::Entity::find()
        .filter(monitors::Column::Slug.eq(slug))
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// All monitors, by name.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Monitor>> {
    monitors::Entity::find()
        .order_by_asc(monitors::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Replaces a monitor's definition and bumps the assignment revision of its probes. A blank
/// sensitive header value keeps the stored secret; a new value replaces it.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`], [`Error::Conflict`] or a database error.
pub async fn update<C: Db>(
    db: &C,
    keyring: &Keyring,
    id: MonitorId,
    mut def: MonitorDef,
    now: UnixMs,
) -> Result<Monitor> {
    def.validate()?;
    let txn = crate::migrate::begin_write(db).await?;
    let existing = monitors::Entity::find_by_id(id.uuid())
        .one(&txn)
        .await?
        .ok_or(Error::NotFound("monitor"))?;
    let (refs, stale) =
        store_sensitive(&txn, keyring, &mut def.spec, &load_refs(&existing)?, now).await?;
    let mut model = encode(id, &def, &refs, existing.created_at, now)?;
    model.heartbeat_token_secret_id = existing.heartbeat_token_secret_id;
    model.heartbeat_token_hash = existing.heartbeat_token_hash;
    let saved = model
        .into_active_model()
        .reset_all()
        .update(&txn)
        .await
        .map_err(|e| match e {
            DbErr::RecordNotUpdated => Error::NotFound("monitor"),
            e => conflict(&format!("monitor {:?}", def.slug))(e),
        })?;
    secrets::delete(&txn, &stale).await?;
    probes::bump_revs(&txn, &probes_of(&txn, id).await?).await?;
    txn.commit().await?;
    decode(saved)
}

/// Deletes a monitor and everything hanging off it (cascade). Returns whether it existed.
///
/// # Errors
/// Database errors.
pub async fn delete<C: Db>(db: &C, id: MonitorId) -> Result<bool> {
    let txn = crate::migrate::begin_write(db).await?;
    let assigned = probes_of(&txn, id).await?;
    let (refs, hb_secret) = match monitors::Entity::find_by_id(id.uuid()).one(&txn).await? {
        Some(row) => (load_refs(&row)?, row.heartbeat_token_secret_id),
        None => (Refs::new(), None),
    };
    let res = monitors::Entity::delete_by_id(id.uuid()).exec(&txn).await?;
    let mut doomed: Vec<Uuid> = refs.into_values().collect();
    doomed.extend(hb_secret);
    secrets::delete(&txn, &doomed).await?;
    probes::bump_revs(&txn, &assigned).await?;
    txn.commit().await?;
    Ok(res.rows_affected == 1)
}

/// Replaces the set of probes running a monitor. Bumps the revision of every probe whose
/// assignments changed, and drops engine state of probes that were removed.
///
/// # Errors
/// [`Error::NotFound`] if the monitor or a probe doesn't exist, or a database error.
/// Whether the monitor alerts its channels when it's degraded (up, but slow), not only
/// when it's down.
///
/// # Errors
/// [`Error::NotFound`] or database errors.
pub async fn set_alert_degraded<C: ConnectionTrait>(
    db: &C,
    id: MonitorId,
    alert_degraded: bool,
) -> Result<()> {
    let res = monitors::Entity::update_many()
        .col_expr(
            monitors::Column::AlertDegraded,
            sea_orm::sea_query::Expr::value(alert_degraded),
        )
        .filter(monitors::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("monitor"));
    }
    Ok(())
}

pub async fn set_probes<C: Db>(db: &C, id: MonitorId, probes: &[ProbeId]) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    let old: BTreeSet<ProbeId> = probes_of(&txn, id).await?.into_iter().collect();
    let new: BTreeSet<ProbeId> = probes.iter().copied().collect();
    let removed: Vec<ProbeId> = old.difference(&new).copied().collect();
    let added: Vec<ProbeId> = new.difference(&old).copied().collect();
    if !removed.is_empty() {
        monitor_probes::Entity::delete_many()
            .filter(monitor_probes::Column::MonitorId.eq(id.uuid()))
            .filter(monitor_probes::Column::ProbeId.is_in(removed.iter().map(|p| p.uuid())))
            .exec(&txn)
            .await?;
        monitor_probe_state::Entity::delete_many()
            .filter(monitor_probe_state::Column::MonitorId.eq(id.uuid()))
            .filter(monitor_probe_state::Column::ProbeId.is_in(removed.iter().map(|p| p.uuid())))
            .exec(&txn)
            .await?;
    }
    if !added.is_empty() {
        let rows = added.iter().map(|p| {
            monitor_probes::Model {
                monitor_id: id.uuid(),
                probe_id: p.uuid(),
            }
            .into_active_model()
            .reset_all()
        });
        monitor_probes::Entity::insert_many(rows)
            .exec_without_returning(&txn)
            .await
            .map_err(|e| match e.sql_err() {
                Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => {
                    Error::NotFound("monitor or probe")
                }
                _ => Error::Db(e),
            })?;
    }
    let changed: Vec<ProbeId> = removed.into_iter().chain(added).collect();
    probes::bump_revs(&txn, &changed).await?;
    txn.commit().await?;
    Ok(())
}

/// Probes assigned to a monitor.
///
/// # Errors
/// Database errors.
pub async fn probes_of<C: ConnectionTrait>(db: &C, id: MonitorId) -> Result<Vec<ProbeId>> {
    Ok(monitor_probes::Entity::find()
        .filter(monitor_probes::Column::MonitorId.eq(id.uuid()))
        .order_by_asc(monitor_probes::Column::ProbeId)
        .all(db)
        .await?
        .into_iter()
        .map(|r| r.probe_id.into())
        .collect())
}

/// Monitors assigned to a probe (the probe's assignment set, before filtering).
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn assigned_to<C: ConnectionTrait>(db: &C, probe: ProbeId) -> Result<Vec<Monitor>> {
    let ids: Vec<_> = monitor_probes::Entity::find()
        .filter(monitor_probes::Column::ProbeId.eq(probe.uuid()))
        .all(db)
        .await?
        .into_iter()
        .map(|r| r.monitor_id)
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    monitors::Entity::find()
        .filter(monitors::Column::Id.is_in(ids))
        .order_by_asc(monitors::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

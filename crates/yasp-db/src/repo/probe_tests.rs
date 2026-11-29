//! One-off probe tests: the dashboard asks one probe to run a check once, now. The probe
//! gets it with its next assignments poll (the request bumps its revision, which wakes the
//! long-poll) and posts the result back. The check is stored sealed, since it may carry
//! secret headers, and rows are deleted after an hour.

use sea_orm::sea_query::Expr;
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use uuid::Uuid;
use yasp_crypto::{Keyring, Purpose, Sealed};
use yasp_model::{CheckSpec, ProbeId, UnixMs};
use yasp_proto::{TestRequest, TestResult};

use crate::entity::probe_tests;
use crate::{Error, Result};

/// A test the probe hasn't picked up within this long is given up.
pub const PICKUP_MS: i64 = 120_000;

fn aad(id: Uuid) -> Vec<u8> {
    format!("probe-test:{id}").into_bytes()
}

/// Queues a test of `spec` on `probe`, and wakes the probe.
///
/// # Errors
/// Crypto or database errors.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    probe: ProbeId,
    spec: &CheckSpec,
    timeout_ms: u32,
    now: UnixMs,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    let json = serde_json::to_vec(spec).map_err(|e| Error::Invalid {
        field: "check",
        reason: e.to_string(),
    })?;
    let sealed = keyring
        .seal(Purpose::Secrets, &aad(id), &json)
        .map_err(Error::Crypto)?;
    probe_tests::ActiveModel {
        id: Set(id),
        probe_id: Set(probe.uuid()),
        spec_sealed: Set(sealed.to_compact()),
        timeout_ms: Set(i32::try_from(timeout_ms).unwrap_or(30_000)),
        created_at: Set(now),
        delivered_at: Set(None),
        finished_at: Set(None),
        result: Set(None),
    }
    .insert(db)
    .await?;
    super::probes::bump_revs(db, &[probe]).await?;
    Ok(id)
}

/// The tests waiting for `probe`, marked as handed over.
///
/// # Errors
/// Crypto or database errors.
pub async fn take_pending<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    probe: ProbeId,
    now: UnixMs,
) -> Result<Vec<TestRequest>> {
    let rows = probe_tests::Entity::find()
        .filter(probe_tests::Column::ProbeId.eq(probe.uuid()))
        .filter(probe_tests::Column::DeliveredAt.is_null())
        .filter(probe_tests::Column::CreatedAt.gt(now - PICKUP_MS))
        .all(db)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let sealed = Sealed::from_compact(&r.spec_sealed).map_err(Error::Crypto)?;
        let json = keyring
            .open(Purpose::Secrets, &aad(r.id), &sealed)
            .map_err(Error::Crypto)?;
        let check: CheckSpec = serde_json::from_slice(&json).map_err(|e| Error::Corrupt {
            table: "probe_tests",
            column: "spec_sealed",
            value: e.to_string(),
        })?;
        probe_tests::Entity::update_many()
            .col_expr(probe_tests::Column::DeliveredAt, Expr::value(now))
            .filter(probe_tests::Column::Id.eq(r.id))
            .exec(db)
            .await?;
        out.push(TestRequest {
            id: r.id,
            check,
            timeout_ms: u32::try_from(r.timeout_ms).unwrap_or(30_000),
        });
    }
    Ok(out)
}

/// Stores a result `probe` sent. Results for other probes' tests are ignored.
///
/// # Errors
/// Database errors.
pub async fn finish<C: ConnectionTrait>(
    db: &C,
    probe: ProbeId,
    result: &TestResult,
    now: UnixMs,
) -> Result<bool> {
    let res = probe_tests::Entity::update_many()
        .col_expr(probe_tests::Column::FinishedAt, Expr::value(now))
        .col_expr(
            probe_tests::Column::Result,
            Expr::value(serde_json::to_value(result).unwrap_or_default()),
        )
        .filter(probe_tests::Column::Id.eq(result.id))
        .filter(probe_tests::Column::ProbeId.eq(probe.uuid()))
        .filter(probe_tests::Column::FinishedAt.is_null())
        .exec(db)
        .await?;
    Ok(res.rows_affected == 1)
}

/// Where a test is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The probe hasn't picked it up yet.
    Waiting,
    /// The probe is running it.
    Running,
    /// Done.
    Done(TestResult),
    /// The probe never picked it up.
    Missed,
}

/// A test's state.
///
/// # Errors
/// Database errors.
pub async fn state<C: ConnectionTrait>(db: &C, id: Uuid, now: UnixMs) -> Result<Option<State>> {
    let Some(r) = probe_tests::Entity::find_by_id(id).one(db).await? else {
        return Ok(None);
    };
    Ok(Some(match (r.result, r.delivered_at) {
        (Some(v), _) => match serde_json::from_value(v) {
            Ok(res) => State::Done(res),
            Err(_) => State::Missed,
        },
        (None, Some(_)) => State::Running,
        (None, None) if now - r.created_at > PICKUP_MS => State::Missed,
        (None, None) => State::Waiting,
    }))
}

/// Deletes tests older than an hour.
///
/// # Errors
/// Database errors.
pub async fn prune<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<u64> {
    Ok(probe_tests::Entity::delete_many()
        .filter(probe_tests::Column::CreatedAt.lt(now - 3_600_000))
        .exec(db)
        .await?
        .rows_affected)
}

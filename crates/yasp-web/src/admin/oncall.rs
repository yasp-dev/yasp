//! On-call rotations: who's on call now and next, the rotations themselves, and overrides.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use uuid::Uuid;
use yasp_db::repo::oncall::{self, Handoff, RotationDef, Shift};
use yasp_db::repo::users;
use yasp_model::{Role, UserId};

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/oncall", get(list).post(create))
        .route("/oncall/new", get(new_form))
        .route("/oncall/{id}", get(edit_form).post(update))
        .route("/oncall/{id}/delete", post(delete))
        .route("/oncall/{id}/overrides", post(add_override))
        .route("/oncall/{id}/overrides/{oid}/delete", post(remove_override))
}

const LENGTHS: &[(u16, &str)] = &[(1, "Every day"), (7, "Every week"), (14, "Every two weeks")];

/// A user's display name: their name, else their email.
fn name_of(all: &[users::User], id: UserId) -> String {
    all.iter().find(|u| u.id == id).map_or_else(
        || "Removed user".to_owned(),
        |u| {
            u.name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .or_else(|| u.email.clone())
                .unwrap_or_else(|| "Unnamed user".into())
        },
    )
}

/// "Mon 12 Oct 09:00" in the rotation's timezone.
fn local(ms: i64, tz: &str) -> String {
    let Ok(z) = jiff::tz::db().get(tz) else {
        return super::when(ms);
    };
    jiff::Timestamp::from_millisecond(ms)
        .map(|t| {
            t.to_zoned_datetime(z)
                .strftime("%a %-d %b %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

struct ShiftLine {
    who: String,
    from: String,
    until: String,
    overridden: bool,
}

struct OverrideLine {
    id: String,
    who: String,
    from: String,
    until: String,
}

struct RotationLine {
    id: String,
    name: String,
    rule: String,
    timezone: String,
    now: Option<ShiftLine>,
    next: Vec<ShiftLine>,
    overrides: Vec<OverrideLine>,
    members: Vec<(String, String)>,
}

#[derive(Template)]
#[template(path = "admin/oncall.html")]
struct ListTpl {
    nav: Nav,
    rotations: Vec<RotationLine>,
    can_edit: bool,
    error: Option<String>,
}

fn shift_line(s: &Shift, all: &[users::User], tz: &str) -> ShiftLine {
    ShiftLine {
        who: name_of(all, s.user),
        from: local(s.starts_at, tz),
        until: local(s.ends_at, tz),
        overridden: s.overridden,
    }
}

fn describe(h: &Handoff) -> String {
    let when = format!("{:02}:{:02}", h.at_minute / 60, h.at_minute % 60);
    match h.every_days {
        1 => format!("Hands over daily at {when}"),
        7 => format!(
            "Hands over weekly, {} at {when}",
            h.start_date.weekday_name()
        ),
        n => format!("Hands over every {n} days at {when}"),
    }
}

trait WeekdayName {
    fn weekday_name(&self) -> &'static str;
}

impl WeekdayName for jiff::civil::Date {
    fn weekday_name(&self) -> &'static str {
        match self.weekday() {
            jiff::civil::Weekday::Monday => "Mondays",
            jiff::civil::Weekday::Tuesday => "Tuesdays",
            jiff::civil::Weekday::Wednesday => "Wednesdays",
            jiff::civil::Weekday::Thursday => "Thursdays",
            jiff::civil::Weekday::Friday => "Fridays",
            jiff::civil::Weekday::Saturday => "Saturdays",
            jiff::civil::Weekday::Sunday => "Sundays",
        }
    }
}

async fn list_tpl(
    st: &AppState,
    user: &CurrentUser,
    notice: Option<String>,
    error: Option<String>,
) -> yasp_db::Result<ListTpl> {
    let now = yasp_db::now_ms();
    let all = users::list(&st.db).await?;
    let mut rotations = Vec::new();
    for r in oncall::list(&st.db).await? {
        let o = oncall::overrides(&st.db, r.id, now).await?;
        let tz = r.def.timezone.clone();
        let shifts = oncall::upcoming(&r.def, &o, now, 4);
        let current = oncall::on_call(&r.def, &o, now);
        rotations.push(RotationLine {
            id: r.id.to_string(),
            rule: describe(&r.def.handoff),
            now: current.as_ref().map(|s| shift_line(s, &all, &tz)),
            next: shifts
                .iter()
                .filter(|s| {
                    current
                        .as_ref()
                        .is_none_or(|c| s.starts_at >= c.ends_at || s.starts_at > now)
                })
                .take(3)
                .map(|s| shift_line(s, &all, &tz))
                .collect(),
            overrides: o
                .iter()
                .map(|x| OverrideLine {
                    id: x.id.to_string(),
                    who: name_of(&all, x.user),
                    from: local(x.starts_at, &tz),
                    until: local(x.ends_at, &tz),
                })
                .collect(),
            members: r
                .def
                .members
                .iter()
                .map(|m| (m.to_string(), name_of(&all, *m)))
                .collect(),
            name: r.def.name,
            timezone: tz,
        });
    }
    Ok(ListTpl {
        nav: Nav::new(user, "oncall", notice),
        rotations,
        can_edit: user.role >= Role::Admin,
        error,
    })
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    match list_tpl(&st, &user, n.ok, None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

#[derive(Template)]
#[template(path = "admin/oncall_form.html")]
struct FormTpl {
    nav: Nav,
    id: Option<String>,
    name: String,
    timezone: String,
    at: String,
    start_date: String,
    lengths: Vec<(String, &'static str, bool)>,
    /// (user id, name, email, in the rotation, position).
    people: Vec<(String, String, String, bool)>,
    error: Option<String>,
}

async fn form_tpl(
    st: &AppState,
    user: &CurrentUser,
    id: Option<Uuid>,
    def: Option<&RotationDef>,
    error: Option<String>,
) -> yasp_db::Result<FormTpl> {
    let all = users::list(&st.db).await?;
    let members: Vec<UserId> = def.map(|d| d.members.clone()).unwrap_or_default();
    // members first, in turn order; then everyone else
    let mut people: Vec<(String, String, String, bool)> = members
        .iter()
        .map(|m| {
            (
                m.to_string(),
                name_of(&all, *m),
                all.iter()
                    .find(|u| u.id == *m)
                    .and_then(|u| u.email.clone())
                    .unwrap_or_default(),
                true,
            )
        })
        .collect();
    for u in all
        .iter()
        .filter(|u| !u.disabled && !members.contains(&u.id))
    {
        people.push((
            u.id.to_string(),
            name_of(&all, u.id),
            u.email.clone().unwrap_or_default(),
            false,
        ));
    }
    let every = def.map_or(7, |d| d.handoff.every_days);
    let mut lengths: Vec<(String, &'static str, bool)> = LENGTHS
        .iter()
        .map(|(v, l)| (v.to_string(), *l, *v == every))
        .collect();
    if !lengths.iter().any(|(_, _, on)| *on) {
        lengths.push((every.to_string(), "custom", true));
    }
    let today = jiff::ZonedDateTime::now().date();
    Ok(FormTpl {
        nav: Nav::new(user, "oncall", None),
        id: id.map(|i| i.to_string()),
        name: def.map(|d| d.name.clone()).unwrap_or_default(),
        timezone: def.map_or_else(|| "UTC".into(), |d| d.timezone.clone()),
        at: def.map_or_else(
            || "09:00".into(),
            |d| {
                format!(
                    "{:02}:{:02}",
                    d.handoff.at_minute / 60,
                    d.handoff.at_minute % 60
                )
            },
        ),
        start_date: def.map_or_else(|| today.to_string(), |d| d.handoff.start_date.to_string()),
        lengths,
        people,
        error,
    })
}

fn def_from(form: &FormData) -> Result<RotationDef, String> {
    let at = form
        .get("at")
        .and_then(|v| v.split_once(':'))
        .and_then(|(h, m)| Some(h.trim().parse::<u16>().ok()? * 60 + m.trim().parse::<u16>().ok()?))
        .ok_or_else(|| "enter a handover time like 09:00".to_owned())?;
    let start_date = form
        .get("start_date")
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| "pick the date the first shift starts".to_owned())?;
    // checked people, in the order given by their position fields
    let mut members: Vec<(u32, UserId)> = form
        .0
        .iter()
        .filter_map(|(k, _)| k.strip_prefix("m_"))
        .filter_map(|id| {
            let uid: UserId = id.parse().ok()?;
            let pos = form
                .get(&format!("pos_{id}"))
                .and_then(|p| p.trim().parse().ok())
                .unwrap_or(u32::MAX);
            Some((pos, uid))
        })
        .collect();
    members.sort_by_key(|(p, _)| *p);
    Ok(RotationDef {
        name: form.text("name").unwrap_or_default(),
        timezone: form.text("timezone").unwrap_or_else(|| "UTC".into()),
        handoff: Handoff {
            every_days: form.get("every").and_then(|v| v.parse().ok()).unwrap_or(7),
            at_minute: at,
            start_date,
        },
        members: members.into_iter().map(|(_, u)| u).collect(),
    })
}

async fn new_form(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match form_tpl(&st, &user, None, None, None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn edit_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let r = match oncall::get(&st.db, id).await {
        Ok(Some(r)) => r,
        Ok(None) => return crate::public_not_found(),
        Err(e) => return internal_error(e),
    };
    match form_tpl(&st, &user, Some(id), Some(&r.def), None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn save(st: &AppState, user: &CurrentUser, id: Option<Uuid>, form: &FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let parsed = def_from(form);
    let res = match &parsed {
        Err(msg) => Err(Ok(msg.clone())),
        Ok(def) => match id {
            None => oncall::create(&st.db, def.clone(), now).await.map(|_| ()),
            Some(id) => oncall::update(&st.db, id, def.clone(), now).await,
        }
        .map_err(user_error),
    };
    match res {
        Ok(()) => done("/admin/oncall", "Rotation saved"),
        Err(Err(r)) => r,
        Err(Ok(msg)) => match form_tpl(st, user, id, parsed.as_ref().ok(), Some(msg)).await {
            Ok(t) => render_invalid(&t),
            Err(e) => internal_error(e),
        },
    }
}

async fn create(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    save(&st, &user, None, &form).await
}

async fn update(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    form: FormData,
) -> Response {
    save(&st, &user, Some(id), &form).await
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<Uuid>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match oncall::delete(&st.db, id).await {
        Ok(_) => done("/admin/oncall", "Rotation deleted"),
        Err(e) => internal_error(e),
    }
}

async fn add_override(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let tz = match oncall::get(&st.db, id).await {
        Ok(Some(r)) => r.def.timezone,
        Ok(None) => return crate::public_not_found(),
        Err(e) => return internal_error(e),
    };
    let parsed =
        super::incidents::local_to_ms(form.get("from").unwrap_or_default(), &tz).and_then(|a| {
            super::incidents::local_to_ms(form.get("until").unwrap_or_default(), &tz)
                .map(|b| (a, b))
        });
    let who: Option<UserId> = form.get("user").and_then(|u| u.parse().ok());
    let res = match (parsed, who) {
        (Err(msg), _) => Err(Ok(msg)),
        (_, None) => Err(Ok("pick who covers".to_owned())),
        (Ok((a, b)), Some(u)) => oncall::add_override(&st.db, id, u, a, b)
            .await
            .map(|_| ())
            .map_err(user_error),
    };
    match res {
        Ok(()) => done("/admin/oncall", "Override added"),
        Err(Err(r)) => r,
        Err(Ok(msg)) => match list_tpl(&st, &user, None, Some(msg)).await {
            Ok(t) => render_invalid(&t),
            Err(e) => internal_error(e),
        },
    }
}

async fn remove_override(
    State(st): State<AppState>,
    user: CurrentUser,
    Path((_id, oid)): Path<(Uuid, Uuid)>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match oncall::remove_override(&st.db, oid).await {
        Ok(_) => done("/admin/oncall", "Override removed"),
        Err(e) => internal_error(e),
    }
}

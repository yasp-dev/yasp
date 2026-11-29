//! Recurring maintenance: schedules that announce each window ahead of time as an ordinary
//! scheduled maintenance (the engine creates them; see `yasp_db::repo::schedules`).

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use uuid::Uuid;
use yasp_db::repo::components;
use yasp_db::repo::schedules::{self, Repeat, Rule, Schedule, ScheduleDef};
use yasp_model::{ComponentId, Role};

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/maintenance/recurring", get(list).post(create))
        .route("/maintenance/recurring/new", get(new_form))
        .route("/maintenance/recurring/{id}", get(edit_form).post(update))
        .route("/maintenance/recurring/{id}/delete", post(delete))
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const WEEKDAY_NAMES: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const DURATIONS: &[(u32, &str)] = &[
    (15, "15 minutes"),
    (30, "30 minutes"),
    (45, "45 minutes"),
    (60, "1 hour"),
    (90, "1½ hours"),
    (120, "2 hours"),
    (180, "3 hours"),
    (240, "4 hours"),
    (360, "6 hours"),
    (480, "8 hours"),
    (720, "12 hours"),
    (1440, "1 day"),
];
const LEADS: &[(u16, &str)] = &[
    (1, "1 day ahead"),
    (3, "3 days ahead"),
    (7, "1 week ahead"),
    (14, "2 weeks ahead"),
    (30, "30 days ahead"),
];

fn hhmm(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn ordinal(n: u8) -> String {
    let suffix = match (n % 10, n % 100) {
        (1, 11) | (2, 12) | (3, 13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

/// A window in its schedule's timezone: "Sun 29 Nov, 02:00–03:30 (Europe/Berlin)".
fn window_text(w: &schedules::Window, timezone: &str) -> String {
    let Ok(tz) = jiff::tz::db().get(timezone) else {
        return super::when(w.start);
    };
    let at = |ms| {
        jiff::Timestamp::from_millisecond(ms)
            .map(|t| t.to_zoned_datetime(tz.clone()))
            .ok()
    };
    match (at(w.start), at(w.end)) {
        (Some(s), Some(e)) => {
            let end = if s.date() == e.date() {
                e.strftime("%H:%M").to_string()
            } else {
                e.strftime("%a %-d %b, %H:%M").to_string()
            };
            format!("{}–{end} ({timezone})", s.strftime("%a %-d %b, %H:%M"))
        }
        _ => super::when(w.start),
    }
}

/// Names joined as prose: "A", "A and B", "A, B and C".
fn and_list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// "Every Sunday, 02:00–03:00 (Europe/Berlin)".
fn describe(def: &ScheduleDef) -> String {
    let when = match &def.rule.repeat {
        Repeat::Day => "Every day".to_owned(),
        Repeat::Week { days } if days.len() == 7 => "Every day".to_owned(),
        Repeat::Week { days } if *days == [1, 2, 3, 4, 5] => "Weekdays".to_owned(),
        Repeat::Week { days } => {
            let names: Vec<&str> = days
                .iter()
                .filter_map(|d| WEEKDAY_NAMES.get(usize::from(*d).checked_sub(1)?).copied())
                .collect();
            format!("Every {}", and_list(&names))
        }
        Repeat::Month { day } => format!("Monthly on the {}", ordinal(*day)),
    };
    let end = (u32::from(def.rule.start_minute) + def.rule.duration_min) % (24 * 60);
    format!(
        "{when}, {}–{} ({})",
        hhmm(def.rule.start_minute),
        hhmm(u16::try_from(end).unwrap_or(0)),
        def.timezone
    )
}

struct Line {
    id: String,
    title: String,
    rule: String,
    next: String,
    components: usize,
    enabled: bool,
}

#[derive(Template)]
#[template(path = "admin/recurring.html")]
struct ListTpl {
    nav: Nav,
    lines: Vec<Line>,
    can_edit: bool,
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    let built: yasp_db::Result<ListTpl> = async {
        let now = yasp_db::now_ms();
        let lines = schedules::list(&st.db)
            .await?
            .into_iter()
            .map(|s| Line {
                id: s.id.to_string(),
                rule: describe(&s.def),
                next: schedules::upcoming(&s.def, now, 1)
                    .first()
                    .map_or_else(|| "–".to_owned(), |w| window_text(w, &s.def.timezone)),
                components: s.def.components.len(),
                enabled: s.def.enabled,
                title: s.def.title,
            })
            .collect();
        Ok(ListTpl {
            nav: Nav::new(&user, "incidents", n.ok),
            lines,
            can_edit: user.role >= Role::Editor,
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

/// Form values as strings.
struct Fields {
    title: String,
    message: String,
    repeat: String,
    days: [bool; 7],
    month_day: String,
    start: String,
    duration: String,
    timezone: String,
    lead: String,
    notify: bool,
    enabled: bool,
    components: Vec<ComponentId>,
}

impl Fields {
    fn blank() -> Self {
        Self {
            title: String::new(),
            message: String::new(),
            repeat: "week".into(),
            days: [false, false, false, false, false, false, true],
            month_day: "1".into(),
            start: "02:00".into(),
            duration: "60".into(),
            timezone: "UTC".into(),
            lead: "7".into(),
            notify: true,
            enabled: true,
            components: Vec::new(),
        }
    }

    fn of(d: &ScheduleDef) -> Self {
        let mut days = [false; 7];
        let (repeat, month_day) = match &d.rule.repeat {
            Repeat::Day => ("day", 1),
            Repeat::Week { days: ds } => {
                for x in ds {
                    if let Some(slot) = days.get_mut(usize::from(*x).saturating_sub(1)) {
                        *slot = true;
                    }
                }
                ("week", 1)
            }
            Repeat::Month { day } => ("month", *day),
        };
        Self {
            title: d.title.clone(),
            message: d.message.clone().unwrap_or_default(),
            repeat: repeat.into(),
            days,
            month_day: month_day.to_string(),
            start: hhmm(d.rule.start_minute),
            duration: d.rule.duration_min.to_string(),
            timezone: d.timezone.clone(),
            lead: d.lead_days.to_string(),
            notify: d.notify,
            enabled: d.enabled,
            components: d.components.clone(),
        }
    }

    fn from_form(form: &FormData) -> Self {
        let g = |k: &str| form.get(k).unwrap_or_default().trim().to_owned();
        let mut days = [false; 7];
        for (i, slot) in days.iter_mut().enumerate() {
            *slot = form.checked(&format!("day{}", i + 1));
        }
        Self {
            title: g("title"),
            message: form.get("message").unwrap_or_default().to_owned(),
            repeat: g("repeat"),
            days,
            month_day: g("month_day"),
            start: g("start"),
            duration: g("duration"),
            timezone: g("timezone"),
            lead: g("lead"),
            notify: form.checked("notify"),
            enabled: form.checked("enabled"),
            components: form
                .0
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .filter_map(|(k, _)| k.strip_prefix("comp_")?.parse().ok())
                .collect(),
        }
    }

    fn def(&self) -> Result<ScheduleDef, String> {
        let repeat = match self.repeat.as_str() {
            "day" => Repeat::Day,
            "month" => Repeat::Month {
                day: self
                    .month_day
                    .parse()
                    .map_err(|_| "pick a day of the month".to_owned())?,
            },
            _ => Repeat::Week {
                days: (1..=7u8)
                    .filter(|d| self.days[usize::from(*d) - 1])
                    .collect(),
            },
        };
        let start_minute = self
            .start
            .split_once(':')
            .and_then(|(h, m)| Some(h.parse::<u16>().ok()? * 60 + m.parse::<u16>().ok()?))
            .ok_or_else(|| "enter a start time like 02:00".to_owned())?;
        Ok(ScheduleDef {
            title: self.title.clone(),
            message: Some(self.message.trim().to_owned()).filter(|m| !m.is_empty()),
            timezone: self.timezone.clone(),
            rule: Rule {
                repeat,
                start_minute,
                duration_min: self
                    .duration
                    .parse()
                    .map_err(|_| "pick how long it lasts".to_owned())?,
            },
            components: self.components.clone(),
            lead_days: self
                .lead
                .parse()
                .map_err(|_| "pick how far ahead to announce".to_owned())?,
            notify: self.notify,
            enabled: self.enabled,
        })
    }
}

#[derive(Template)]
#[template(path = "admin/recurring_form.html")]
struct FormTpl {
    nav: Nav,
    /// `None` when new.
    id: Option<String>,
    f: Fields,
    /// (weekday number 1–7, short name, checked).
    days: Vec<(u8, &'static str, bool)>,
    month_days: Vec<(String, bool)>,
    durations: Vec<(String, &'static str, bool)>,
    leads: Vec<(String, &'static str, bool)>,
    /// (id, name, checked).
    comps: Vec<(String, String, bool)>,
    /// The next few windows, as a preview.
    preview: Vec<String>,
    error: Option<String>,
}

async fn form_tpl(
    st: &AppState,
    user: &CurrentUser,
    id: Option<Uuid>,
    f: Fields,
    error: Option<String>,
) -> yasp_db::Result<FormTpl> {
    let comps = components::list(&st.db)
        .await?
        .into_iter()
        .map(|c| (c.id.to_string(), c.def.name, f.components.contains(&c.id)))
        .collect();
    let preview = f
        .def()
        .ok()
        .map(|d| {
            schedules::upcoming(&d, yasp_db::now_ms(), 3)
                .into_iter()
                .map(|w| window_text(&w, &d.timezone))
                .collect()
        })
        .unwrap_or_default();
    let mut durations: Vec<(String, &'static str, bool)> = DURATIONS
        .iter()
        .map(|(v, l)| (v.to_string(), *l, v.to_string() == f.duration))
        .collect();
    if !durations.iter().any(|(_, _, on)| *on) && !f.duration.is_empty() {
        durations.push((f.duration.clone(), "custom", true));
    }
    Ok(FormTpl {
        nav: Nav::new(user, "incidents", None),
        id: id.map(|i| i.to_string()),
        days: WEEKDAYS
            .iter()
            .enumerate()
            .map(|(i, n)| (u8::try_from(i + 1).unwrap_or(1), *n, f.days[i]))
            .collect(),
        month_days: (1..=31)
            .map(|d: u8| (d.to_string(), d.to_string() == f.month_day))
            .collect(),
        durations,
        leads: LEADS
            .iter()
            .map(|(v, l)| (v.to_string(), *l, v.to_string() == f.lead))
            .collect(),
        comps,
        preview,
        error,
        f,
    })
}

async fn new_form(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match form_tpl(&st, &user, None, Fields::blank(), None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn edit_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let s: Schedule = match schedules::get(&st.db, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return crate::public_not_found(),
        Err(e) => return internal_error(e),
    };
    match form_tpl(&st, &user, Some(id), Fields::of(&s.def), None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn save(st: &AppState, user: &CurrentUser, id: Option<Uuid>, form: &FormData) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let f = Fields::from_form(form);
    let now = yasp_db::now_ms();
    let res = match f.def() {
        Err(msg) => Err(Ok(msg)),
        Ok(def) => match id {
            None => schedules::create(&st.db, def, now).await.map(|_| ()),
            Some(id) => schedules::update(&st.db, id, def, now).await,
        }
        .map_err(user_error),
    };
    match res {
        Ok(()) => done(
            "/admin/maintenance/recurring",
            if id.is_some() {
                "Recurring maintenance saved"
            } else {
                "Recurring maintenance set up; windows are announced ahead of time"
            },
        ),
        Err(Err(r)) => r,
        Err(Ok(msg)) => match form_tpl(st, user, id, f, Some(msg)).await {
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
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match schedules::delete(&st.db, id).await {
        Ok(_) => done(
            "/admin/maintenance/recurring",
            "Recurring maintenance deleted; windows already announced stay",
        ),
        Err(e) => internal_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_read_like_sentences() {
        let def = |repeat, start_minute, duration_min| ScheduleDef {
            title: "x".into(),
            message: None,
            timezone: "Europe/Berlin".into(),
            rule: Rule {
                repeat,
                start_minute,
                duration_min,
            },
            components: vec![],
            lead_days: 7,
            notify: true,
            enabled: true,
        };
        assert_eq!(
            describe(&def(Repeat::Week { days: vec![7] }, 120, 60)),
            "Every Sunday, 02:00–03:00 (Europe/Berlin)"
        );
        assert_eq!(
            describe(&def(
                Repeat::Week {
                    days: vec![1, 2, 3, 4, 5]
                },
                1410,
                60
            )),
            "Weekdays, 23:30–00:30 (Europe/Berlin)"
        );
        assert_eq!(
            describe(&def(Repeat::Month { day: 22 }, 0, 30)),
            "Monthly on the 22nd, 00:00–00:30 (Europe/Berlin)"
        );
    }
}

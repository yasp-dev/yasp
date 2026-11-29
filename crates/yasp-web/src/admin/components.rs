//! Components: list, create, edit, link monitors, delete.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::components::{self, Component, ComponentDef};
use yasp_db::repo::{monitors, state};
use yasp_model::{AutoIncident, Combine, ComponentId, DownAs, MonitorId, Role};

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/components", get(list).post(create))
        .route("/components/new", get(new_form))
        .route("/components/{id}", get(detail).post(update))
        .route("/components/{id}/delete", post(delete))
        .route("/components/{id}/override", post(set_override))
        .route("/groups", post(create_group))
        .route("/layout", post(save_layout))
        .route("/groups/{id}", post(update_group))
        .route("/groups/{id}/move", post(move_group))
        .route("/groups/{id}/delete", post(delete_group))
        .route("/components/{id}/override/clear", post(clear_override))
}

#[derive(Clone, Default)]
pub(crate) struct Fields {
    slug: String,
    name: String,
    description: String,
    combine: String,
    auto_incident: String,
    show_uptime: bool,
    show_response_time: bool,
    show_regions: bool,
    /// Identity-provider groups that may see it, comma-separated (empty: everyone).
    audience: String,
    /// SLA target as text, e.g. `99.9` (empty: none).
    sla: String,
    /// Group id, `""` for none, or `new`.
    group: String,
    new_group: String,
}

impl Fields {
    fn from_def(d: &ComponentDef) -> Self {
        Self {
            slug: d.slug.clone(),
            name: d.name.clone(),
            description: d.description.clone().unwrap_or_default(),
            combine: d.combine.to_string(),
            auto_incident: d.auto_incident.to_string(),
            show_uptime: d.show_uptime,
            show_response_time: d.show_response_time,
            show_regions: d.show_regions,
            audience: d.audience.join(", "),
            sla: d
                .sla_target
                .map(|t| {
                    format!("{}.{:02}", t / 100, t % 100)
                        .trim_end_matches('0')
                        .trim_end_matches('.')
                        .to_owned()
                })
                .unwrap_or_default(),
            group: String::new(),
            new_group: String::new(),
        }
    }
    fn from_form(f: &FormData) -> Self {
        let g = |k: &str| f.get(k).unwrap_or_default().trim().to_owned();
        let name = g("name");
        let slug = Some(g("slug"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| yasp_db::repo::slugify(&name));
        Self {
            slug,
            name,
            description: g("description"),
            combine: g("combine"),
            auto_incident: g("auto_incident"),
            show_uptime: f.checked("show_uptime"),
            show_response_time: f.checked("show_response_time"),
            show_regions: f.checked("show_regions"),
            audience: if f.get("who") == Some("groups") {
                g("audience")
            } else {
                String::new()
            },
            sla: g("sla"),
            group: g("group"),
            new_group: g("new_group"),
        }
    }
    fn to_def(&self) -> Result<ComponentDef, String> {
        let mut d = ComponentDef::new(&self.slug, &self.name);
        d.description = Some(self.description.clone()).filter(|s| !s.is_empty());
        d.combine = self.combine.parse::<Combine>().unwrap_or_default();
        d.auto_incident = self
            .auto_incident
            .parse::<AutoIncident>()
            .unwrap_or_default();
        d.show_uptime = self.show_uptime;
        d.show_response_time = self.show_response_time;
        d.show_regions = self.show_regions;
        d.audience = self
            .audience
            .split([',', '\n'])
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(str::to_owned)
            .collect();
        d.sla_target = if self.sla.is_empty() {
            None
        } else {
            let v: f64 = self
                .sla
                .trim_end_matches('%')
                .trim()
                .parse()
                .map_err(|_| "SLA target: a percentage like 99.9".to_owned())?;
            if !(50.0..=100.0).contains(&v) {
                return Err("SLA target: between 50 and 100 percent".into());
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Some((v * 100.0).round() as u16)
        };
        Ok(d)
    }
}

pub(crate) struct MonitorChoice {
    id: String,
    name: String,
    linked: bool,
    partial: bool,
    /// Current state, shown next to the name.
    state: yasp_model::MonitorState,
}

#[derive(Template)]
#[template(path = "admin/component.html")]
struct DetailTpl {
    nav: Nav,
    id: Option<String>,
    title: String,
    f: Fields,
    status: String,
    monitors: Vec<MonitorChoice>,
    error: Option<String>,
    can_edit: bool,
    /// Which rule decides the status: monitors, a manual status, an incident or maintenance.
    source: String,
    /// What the monitors alone say.
    auto_status: String,
    /// The manual status in force: (status, reason, until).
    manual: Option<(String, String, String)>,
    groups: Vec<(String, String)>,
    /// `none` (no monitors linked), `silent` (none of them reporting) or `ok`.
    monitor_health: &'static str,
}

async fn monitor_choices(
    st: &AppState,
    links: &[(MonitorId, DownAs)],
) -> yasp_db::Result<Vec<MonitorChoice>> {
    let mut out = Vec::new();
    for m in monitors::list(&st.db).await? {
        let link = links.iter().find(|(id, _)| *id == m.id);
        let state = if m.def.enabled {
            state::load_monitor_state(&st.db, m.id)
                .await?
                .map_or(yasp_model::MonitorState::Unknown, |(s, _)| s)
        } else {
            yasp_model::MonitorState::Unknown
        };
        out.push(MonitorChoice {
            id: m.id.to_string(),
            name: m.def.name,
            linked: link.is_some(),
            partial: link.is_some_and(|(_, d)| *d == DownAs::PartialOutage),
            state,
        });
    }
    Ok(out)
}

fn links_from(form: &FormData) -> Vec<(MonitorId, DownAs)> {
    form.all("monitor")
        .into_iter()
        .filter_map(|m| m.parse::<MonitorId>().ok())
        .map(|m| {
            let partial = form.checked(&format!("partial_{m}"));
            (
                m,
                if partial {
                    DownAs::PartialOutage
                } else {
                    DownAs::MajorOutage
                },
            )
        })
        .collect()
}

async fn new_form(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match monitor_choices(&st, &[]).await {
        Ok(monitors) => render(&DetailTpl {
            monitor_health: "ok",
            groups: group_choices(&st).await,
            source: String::new(),
            auto_status: String::new(),
            manual: None,
            nav: Nav::new(&user, "components", None),
            id: None,
            title: "Add component".into(),
            f: Fields {
                show_uptime: true,
                combine: "worst".into(),
                auto_incident: "draft".into(),
                ..Fields::default()
            },
            status: String::new(),
            monitors,
            error: None,
            can_edit: true,
        }),
        Err(e) => internal_error(e),
    }
}

async fn save(
    st: &AppState,
    id: Option<ComponentId>,
    form: &FormData,
) -> Result<Component, Result<String, Response>> {
    let f = Fields::from_form(form);
    let def = f.to_def().map_err(Ok)?;
    let now = yasp_db::now_ms();
    let c = match id {
        None => components::create(&st.db, def, now).await,
        Some(id) => components::update(&st.db, id, def, now).await,
    }
    .map_err(user_error)?;
    components::set_monitors(&st.db, c.id, &links_from(form))
        .await
        .map_err(user_error)?;
    let page = yasp_db::repo::pages::ensure_default(&st.db, now)
        .await
        .map_err(user_error)?;
    let group = match f.group.as_str() {
        "" => None,
        "new" if !f.new_group.is_empty() => Some(
            yasp_db::repo::groups::create(&st.db, page.id, &f.new_group)
                .await
                .map_err(user_error)?
                .id,
        ),
        "new" => None,
        other => other.parse().ok(),
    };
    yasp_db::repo::groups::place(&st.db, page.id, c.id, group)
        .await
        .map_err(user_error)?;
    Ok(c)
}

/// Groups for the picker: (id, name).
async fn group_choices(st: &AppState) -> Vec<(String, String)> {
    let Ok(page) = yasp_db::repo::pages::ensure_default(&st.db, yasp_db::now_ms()).await else {
        return Vec::new();
    };
    yasp_db::repo::groups::list(&st.db, page.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|g| (g.id.to_string(), g.name))
        .collect()
}

async fn create(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match save(&st, None, &form).await {
        Ok(c) => done(&format!("/admin/components/{}", c.id), "Component created"),
        Err(Err(r)) => r,
        Err(Ok(msg)) => {
            let links = links_from(&form);
            match monitor_choices(&st, &links).await {
                Ok(monitors) => render_invalid(&DetailTpl {
                    monitor_health: "ok",
                    groups: group_choices(&st).await,
                    source: String::new(),
                    auto_status: String::new(),
                    manual: None,
                    nav: Nav::new(&user, "components", None),
                    id: None,
                    title: "Add component".into(),
                    f: Fields::from_form(&form),
                    status: String::new(),
                    monitors,
                    error: Some(msg),
                    can_edit: true,
                }),
                Err(e) => internal_error(e),
            }
        }
    }
}

async fn detail_tpl(
    st: &AppState,
    user: &CurrentUser,
    id: ComponentId,
    notice: Option<String>,
    form: Option<&FormData>,
    error: Option<String>,
) -> yasp_db::Result<Option<DetailTpl>> {
    let Some(c) = components::get(&st.db, id).await? else {
        return Ok(None);
    };
    let links = match form {
        Some(f) => links_from(f),
        None => components::monitors_of(&st.db, id).await?,
    };
    let now = yasp_db::now_ms();
    let current = state::load_component_status(&st.db, id).await?;
    let status = current.map_or("operational".into(), |s| s.status.to_string());
    let manual = components::active_override(&st.db, id, now)
        .await?
        .map(|o| {
            (
                o.status.to_string(),
                o.reason.unwrap_or_default(),
                o.expires_at.map_or_else(
                    || "until you clear it".into(),
                    |e| format!("until {}", super::when(e)),
                ),
            )
        });
    let mut f = form.map_or_else(|| Fields::from_def(&c.def), Fields::from_form);
    if form.is_none() {
        let page = yasp_db::repo::pages::ensure_default(&st.db, now).await?;
        f.group = yasp_db::repo::groups::placements(&st.db, page.id)
            .await?
            .get(&id)
            .map(ToString::to_string)
            .unwrap_or_default();
    }
    let monitors = monitor_choices(st, &links).await?;
    let linked: Vec<_> = monitors.iter().filter(|m| m.linked).collect();
    let monitor_health = if linked.is_empty() {
        "none"
    } else if linked
        .iter()
        .all(|m| m.state == yasp_model::MonitorState::Unknown)
    {
        "silent"
    } else {
        "ok"
    };
    Ok(Some(DetailTpl {
        monitor_health,
        groups: group_choices(st).await,
        source: current.map_or("auto".into(), |s| s.source.to_string()),
        auto_status: current.map_or("operational".into(), |s| s.auto_status.to_string()),
        manual,
        nav: Nav::new(user, "components", notice),
        id: Some(id.to_string()),
        title: c.def.name.clone(),
        f,
        status,
        monitors,
        error,
        can_edit: user.role >= Role::Editor,
    }))
}

async fn detail(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Query(n): Query<Notice>,
) -> Response {
    let Ok(id) = id.parse() else {
        return crate::public_not_found();
    };
    match detail_tpl(&st, &user, id, n.ok, None, None).await {
        Ok(Some(t)) => render(&t),
        Ok(None) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

async fn update(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse() else {
        return crate::public_not_found();
    };
    match save(&st, Some(id), &form).await {
        Ok(_) => done(&format!("/admin/components/{id}"), "Component saved"),
        Err(Err(r)) => r,
        Err(Ok(msg)) => match detail_tpl(&st, &user, id, None, Some(&form), Some(msg)).await {
            Ok(Some(t)) => render_invalid(&t),
            Ok(None) => crate::public_not_found(),
            Err(e) => internal_error(e),
        },
    }
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse() else {
        return crate::public_not_found();
    };
    match components::delete(&st.db, id).await {
        Ok(_) => done("/admin/components", "Component deleted"),
        Err(e) => internal_error(e),
    }
}

struct Line {
    id: String,
    name: String,
    status: String,
    /// Set by hand, an incident or maintenance rather than monitors.
    source: String,
}

#[derive(Template)]
#[template(path = "admin/components.html")]
struct ListTpl {
    nav: Nav,
    can_edit: bool,
    /// The page's top-level order: runs of ungrouped components, and groups with members.
    blocks: Vec<Block>,
    /// Every status page: (id, name, the one shown).
    pages: Vec<(String, String, bool)>,
    page_id: String,
    page_name: String,
    page_is_default: bool,
}

/// The status page being arranged: `?page=` / a `page` form field, or the main page.
pub(super) async fn chosen_page(
    st: &AppState,
    raw: Option<&str>,
) -> yasp_db::Result<yasp_db::repo::pages::Page> {
    if let Some(id) = raw.and_then(|r| r.parse::<yasp_model::PageId>().ok())
        && let Some(p) = yasp_db::repo::pages::get(&st.db, id).await?
    {
        return Ok(p);
    }
    yasp_db::repo::pages::ensure_default(&st.db, yasp_db::now_ms()).await
}

fn back_to(page: Option<&str>) -> String {
    match page.filter(|p| !p.is_empty()) {
        Some(p) => format!("/admin/components?page={}", urlencoding_min(p)),
        None => "/admin/components".into(),
    }
}

/// Page ids are UUIDs; anything else is dropped rather than echoed into a URL.
fn urlencoding_min(p: &str) -> String {
    p.chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '-')
        .collect()
}

fn page_back(page: &yasp_db::repo::pages::Page) -> String {
    if page.is_default {
        "/admin/components".into()
    } else {
        format!("/admin/components?page={}", page.id)
    }
}

struct GroupLine {
    id: String,
    name: String,
    collapsed: bool,
}

/// A run of ungrouped components (`group: None`), or a group and its members.
struct Block {
    group: Option<GroupLine>,
    members: Vec<Line>,
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    let built: yasp_db::Result<ListTpl> = async {
        let page = chosen_page(&st, n.page.as_deref()).await?;
        let pages = yasp_db::repo::pages::list(&st.db)
            .await?
            .into_iter()
            .map(|p| (p.id.to_string(), p.name, p.id == page.id))
            .collect();
        let groups = yasp_db::repo::groups::list(&st.db, page.id).await?;
        let mut all = components::list(&st.db).await?;
        let lay = yasp_db::repo::groups::layout(&st.db, page.id).await?;
        if !page.is_default {
            all.retain(|c| lay.contains_key(&c.id));
        }
        yasp_db::repo::groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
        let ids: Vec<_> = all.iter().map(|c| c.id).collect();
        let mut lines = std::collections::HashMap::new();
        for c in all {
            let cur = state::load_component_status(&st.db, c.id).await?;
            lines.insert(
                c.id,
                Line {
                    id: c.id.to_string(),
                    name: c.def.name,
                    status: cur.map_or("operational".into(), |s| s.status.to_string()),
                    source: cur.map_or("auto".into(), |s| s.source.to_string()),
                },
            );
        }
        let mut blocks: Vec<Block> = Vec::new();
        for item in yasp_db::repo::groups::arrange(&groups, &ids, &lay) {
            match item {
                yasp_db::repo::groups::Placed::Component(c) => {
                    let Some(line) = lines.remove(&c) else {
                        continue;
                    };
                    match blocks.last_mut() {
                        Some(Block {
                            group: None,
                            members,
                        }) => members.push(line),
                        _ => blocks.push(Block {
                            group: None,
                            members: vec![line],
                        }),
                    }
                }
                yasp_db::repo::groups::Placed::Group(gid, members) => {
                    let Some(g) = groups.iter().find(|g| g.id == gid) else {
                        continue;
                    };
                    blocks.push(Block {
                        group: Some(GroupLine {
                            id: g.id.to_string(),
                            name: g.name.clone(),
                            collapsed: g.collapsed,
                        }),
                        members: members.iter().filter_map(|c| lines.remove(c)).collect(),
                    });
                }
            }
        }
        Ok(ListTpl {
            blocks,
            pages,
            page_id: page.id.to_string(),
            page_name: page.name.clone(),
            page_is_default: page.is_default,
            nav: Nav::new(&user, "components", n.ok),
            can_edit: user.role >= Role::Editor,
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn set_override(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<ComponentId>() else {
        return crate::public_not_found();
    };
    let back = format!("/admin/components/{id}");
    let Some(status) = form
        .get("status")
        .and_then(|s| s.parse::<yasp_model::ComponentStatus>().ok())
    else {
        return done(&back, "Choose a status");
    };
    let now = yasp_db::now_ms();
    let expires = match form.get("for") {
        Some("1h") => Some(now + 3_600_000),
        Some("4h") => Some(now + 4 * 3_600_000),
        Some("24h") => Some(now + 24 * 3_600_000),
        _ => None,
    };
    match components::set_override(
        &st.db,
        id,
        status,
        form.text("reason").as_deref(),
        expires,
        Some(user.user_id),
        now,
    )
    .await
    {
        Ok(()) => done(&back, "Status set; the status page updates within seconds"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&back, &msg),
            Err(r) => r,
        },
    }
}

async fn clear_override(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<ComponentId>() else {
        return crate::public_not_found();
    };
    match components::clear_override(&st.db, id, Some(user.user_id), yasp_db::now_ms()).await {
        Ok(()) => done(
            &format!("/admin/components/{id}"),
            "Manual status cleared; monitors decide again",
        ),
        Err(e) => internal_error(e),
    }
}

async fn create_group(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let page = match chosen_page(&st, form.get("page")).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let back = page_back(&page);
    match yasp_db::repo::groups::create(&st.db, page.id, form.get("name").unwrap_or_default()).await
    {
        Ok(_) => done(&back, "Group added; drag components into it"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&back, &msg),
            Err(r) => r,
        },
    }
}

async fn update_group(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<uuid::Uuid>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match yasp_db::repo::groups::update(
        &st.db,
        id,
        form.get("name").unwrap_or_default(),
        form.checked("collapsed"),
    )
    .await
    {
        Ok(()) => done(&back_to(form.get("page")), "Group saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&back_to(form.get("page")), &msg),
            Err(r) => r,
        },
    }
}

async fn move_group(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<uuid::Uuid>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let page = match chosen_page(&st, form.get("page")).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let by = if form.get("dir") == Some("up") { -1 } else { 1 };
    match yasp_db::repo::groups::shift(&st.db, page.id, id, by).await {
        Ok(()) => done(&page_back(&page), "Group moved"),
        Err(e) => internal_error(e),
    }
}

async fn delete_group(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<uuid::Uuid>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match yasp_db::repo::groups::delete(&st.db, id).await {
        Ok(_) => done(
            &back_to(form.get("page")),
            "Group deleted; its components are ungrouped",
        ),
        Err(e) => internal_error(e),
    }
}

/// The arrangement from the components page: top-level entries in order.
#[derive(serde::Deserialize)]
struct LayoutBody {
    items: Vec<LayoutItem>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum LayoutItem {
    Group {
        group: uuid::Uuid,
        components: Vec<ComponentId>,
    },
    Component {
        component: ComponentId,
    },
}

/// Saves a drag-and-drop arrangement (JSON from the components page).
async fn save_layout(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(n): Query<Notice>,
    body: axum::body::Bytes,
) -> Response {
    use axum::response::IntoResponse;
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(l) = serde_json::from_slice::<LayoutBody>(&body) else {
        return (axum::http::StatusCode::BAD_REQUEST, "bad layout").into_response();
    };
    let page = match chosen_page(&st, n.page.as_deref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    use yasp_db::repo::groups::Placed;
    // arranging only: on other pages, which components show is chosen in its settings
    let shown = if page.is_default {
        None
    } else {
        match yasp_db::repo::groups::layout(&st.db, page.id).await {
            Ok(lay) => Some(lay),
            Err(e) => return internal_error(e),
        }
    };
    let ok = |c: &ComponentId| shown.as_ref().is_none_or(|lay| lay.contains_key(c));
    let items: Vec<Placed> = l
        .items
        .into_iter()
        .filter_map(|i| match i {
            LayoutItem::Component { component } => {
                ok(&component).then_some(Placed::Component(component))
            }
            LayoutItem::Group { group, components } => Some(Placed::Group(
                group,
                components.into_iter().filter(|c| ok(c)).collect(),
            )),
        })
        .collect();
    match yasp_db::repo::groups::save_arrangement(&st.db, page.id, &items).await {
        Ok(()) => axum::http::StatusCode::NO_CONTENT.into_response(),
        Err(e) => internal_error(e),
    }
}

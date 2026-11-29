//! Status pages (admin): the list, adding pages, and each page's settings: name, address
//! (ID and custom domain), components, visibility, branding, search and sharing.
//! `/admin/page/…` edits the main page; `/admin/pages/{id}/…` any page.

use askama::Template;
use axum::Router;
use axum::extract::{Multipart, Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::{assets, pages};
use yasp_model::Role;

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    let per_page = || {
        Router::new()
            .route("/", get(show).post(save))
            .route("/logo", post(upload_logo))
            .route("/access", post(save_access))
            .route("/customise", post(save_customise))
            .route("/metrics", post(add_metric))
            .route("/metrics/delete", post(delete_metric))
            .route("/seo", post(save_seo))
            .route("/image", post(upload_image))
            .route("/image/remove", post(remove_image))
            .route("/logo/remove", post(remove_logo))
            .route("/address", post(save_address))
            .route("/components", post(save_components))
            .route("/delete", post(delete_page))
            .route("/static", post(save_static))
            .route("/static/publish", post(publish_static))
    };
    Router::new()
        .route("/pages", get(list_pages).post(create_page))
        .nest("/page", per_page())
        .nest("/pages/{id}", per_page())
}

/// The page a settings request is for: `/admin/pages/{id}` or the main page.
async fn target(st: &AppState, id: Option<&Path<String>>) -> yasp_db::Result<pages::Page> {
    match id {
        Some(Path(raw)) => {
            let pid: yasp_model::PageId =
                raw.parse().map_err(|_| yasp_db::Error::NotFound("page"))?;
            pages::get(&st.db, pid)
                .await?
                .ok_or(yasp_db::Error::NotFound("page"))
        }
        None => pages::ensure_default(&st.db, yasp_db::now_ms()).await,
    }
}

fn back(id: Option<&Path<String>>) -> String {
    id.map_or_else(
        || "/admin/page".to_owned(),
        |Path(i)| format!("/admin/pages/{i}"),
    )
}

#[derive(Template)]
#[template(path = "admin/page.html")]
struct PageTpl {
    nav: Nav,
    /// Where this page's settings forms post.
    root: String,
    pid: String,
    is_default: bool,
    slug: String,
    domain: String,
    /// The page's public address.
    address: String,
    /// Allowed groups, comma-separated.
    groups: String,
    /// Components: (id, name, shown on this page).
    comps: Vec<(String, String, bool)>,
    /// The page's language (`auto`: each visitor's).
    language: String,
    langs: &'static [(&'static str, &'static str)],
    /// Expiry of the built-in HTTPS certificate for the custom domain.
    cert: Option<String>,
    /// The yasp server's host, for DNS instructions.
    base_host: String,
    name: String,
    description: String,
    timezone: String,
    accent: String,
    has_accent: bool,
    logo: Option<String>,
    error: Option<String>,
    private: bool,
    oidc: bool,
    /// Other ways into a private page.
    viewers: String,
    networks: String,
    has_password: bool,
    smtp: bool,
    /// Custom code and emails.
    custom_css: String,
    header_html: String,
    footer_html: String,
    email_footer: String,
    email_from: String,
    reply_to: String,
    /// Public metrics: (id, name, unit, where from, push URL for pushed ones).
    metrics: Vec<(String, String, String, String, Option<String>)>,
    /// Monitors a metric can chart: (id, name).
    monitors: Vec<(String, String)>,
    indexable: bool,
    seo_title: String,
    favicon: Option<String>,
    og_image: Option<String>,
    base: String,
    /// This page's path on this server, for previews in the dashboard (`""` or `/p/{slug}`).
    local_root: String,
    /// Copy-paste snippets for badges and embeds: (heading, what it does, code).
    snippets: Vec<(&'static str, &'static str, String)>,
    /// A component slug to show in the per-component badge examples.
    example_slug: String,
    /// The page's theme, and every theme: (id, name, what it looks like).
    theme: String,
    themes: &'static [(&'static str, &'static str, &'static str)],
    /// The static copy's settings (default when never set up).
    stat: yasp_db::repo::static_copy::Target,
    /// How the last publish went, in words, and whether it failed.
    stat_last: Option<(String, bool)>,
}

/// The public page's themes, in the order the picker shows them. Ids match
/// [`pages::THEMES`].
const THEMES: &[(&str, &str, &str)] = &[
    (
        "brutalist",
        "Neo-brutalist",
        "Thick outlines, hard shadows, loud status band",
    ),
    (
        "minimal",
        "Minimalist",
        "White space and hairlines, no boxes",
    ),
    (
        "constructivism",
        "Constructivism",
        "Cream, black and crimson, diagonal wedges",
    ),
    ("glass", "Glassmorphism", "Frosted cards over soft colour"),
    (
        "neumorphism",
        "Neumorphism",
        "Soft surfaces pressed out of the page",
    ),
    ("clay", "Claymorphism", "Puffy, rounded, pastel"),
    (
        "skeuomorphism",
        "Skeuomorphism",
        "Metal, linen and a backlit display",
    ),
    ("material", "Material", "Tonal surfaces and elevation"),
    ("bento", "Bento grid", "Rounded tiles of different sizes"),
];

/// Badge and embed snippets for a page at `address`.
fn snippets(address: &str, name: &str) -> Vec<(&'static str, &'static str, String)> {
    let alt = name.replace('"', "&quot;");
    vec![
        (
            "Status badge (Markdown)",
            "For READMEs and wikis. It shows the page's current status and links to it.",
            format!("[![{name}]({address}/badge.svg)]({address})"),
        ),
        (
            "Status badge (HTML)",
            "The same badge for any web page. Add ?label=Your+text to change its label.",
            format!(r#"<a href="{address}"><img src="{address}/badge.svg" alt="{alt}"></a>"#),
        ),
        (
            "Status card",
            "A small card for another site, in an iframe. Drop ?components=1 for just the headline (then 6.5rem tall); ?theme=light or dark fixes the theme.",
            format!(
                r#"<iframe src="{address}/embed?components=1" title="{alt}" style="border:0;width:100%;max-width:28rem;height:22rem"></iframe>"#
            ),
        ),
        (
            "Incident notice",
            "Shows a small notice in a corner of your site while an incident or maintenance is under way, and nothing otherwise. data-position takes bottom-left, bottom-right, top-left or top-right.",
            format!(
                r#"<script src="{address}/embed.js" data-position="bottom-left" async></script>"#
            ),
        ),
    ]
}

async fn tpl(
    st: &AppState,
    user: &CurrentUser,
    id: Option<&Path<String>>,
    notice: Option<String>,
    error: Option<String>,
) -> yasp_db::Result<PageTpl> {
    let p = target(st, id).await?;
    let mine = pages::component_ids(&st.db, &p).await?;
    let comps = yasp_db::repo::components::list(&st.db)
        .await?
        .into_iter()
        .map(|c| (c.id.to_string(), c.def.name, mine.contains(&c.id)))
        .collect();
    let address = crate::public::page_base(&p);
    let snippet_name = p.name.clone();
    let example_slug = yasp_db::repo::components::list(&st.db)
        .await?
        .into_iter()
        .find(|c| p.is_default || mine.contains(&c.id))
        .map_or_else(|| "api".to_owned(), |c| c.def.slug);
    // a certificate from yasp's built-in HTTPS, if it issued one for this domain
    let cert = match &p.custom_domain {
        Some(d) => yasp_db::repo::settings::get::<_, serde_json::Value>(&st.db, "tls.acme")
            .await?
            .and_then(|v| v["certs"][d.as_str()]["not_after"].as_i64())
            .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
            .map(|t| t.strftime("%Y-%m-%d").to_string()),
        None => None,
    };
    let stat = yasp_db::repo::static_copy::get(&st.db, p.id)
        .await?
        .unwrap_or_else(|| yasp_db::repo::static_copy::Target {
            region: "auto".into(),
            ..Default::default()
        });
    let stat_last = stat.last.as_ref().map(|l| match &l.error {
        Some(e) => (
            format!(
                "Publishing failed {}: {e}",
                super::ago(Some(l.at), yasp_db::now_ms())
            ),
            true,
        ),
        None => (
            format!(
                "Published {}: {} files, {} changed",
                super::ago(Some(l.at), yasp_db::now_ms()),
                l.files,
                l.uploaded
            ),
            false,
        ),
    });
    let all_monitors = yasp_db::repo::monitors::list(&st.db).await?;
    let metric_lines = yasp_db::repo::metrics::list(&st.db, p.id)
        .await?
        .into_iter()
        .map(|m| {
            use yasp_db::repo::metrics::Source;
            let (from, push) = match m.source {
                Source::Push => (
                    "Pushed through the API".to_owned(),
                    Some(format!(
                        "{}/api/v1/metrics/{}/points",
                        st.probe_api.base_url.trim_end_matches('/'),
                        m.id
                    )),
                ),
                Source::Monitor(id) => (
                    all_monitors.iter().find(|x| x.id == id).map_or_else(
                        || "A deleted monitor".to_owned(),
                        |x| format!("Response time of {}", x.def.name),
                    ),
                    None,
                ),
            };
            (m.id.to_string(), m.name, m.unit, from, push)
        })
        .collect();
    let monitor_choices = all_monitors
        .iter()
        .filter(|m| !m.def.kind.is_push())
        .map(|m| (m.id.to_string(), m.def.name.clone()))
        .collect();
    Ok(PageTpl {
        theme: p.theme.clone(),
        themes: THEMES,
        stat,
        stat_last,
        cert,
        language: p.language.clone(),
        langs: crate::i18n::LANGS,
        root: format!("/admin/pages/{}", p.id),
        pid: p.id.to_string(),
        is_default: p.is_default,
        slug: p.slug.clone(),
        domain: p.custom_domain.clone().unwrap_or_default(),
        address: address.clone(),
        groups: p.allowed_groups.join(", "),
        comps,
        base_host: url::Url::parse(&st.probe_api.base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default(),
        nav: Nav::new(user, "page", notice),
        name: p.name,
        description: p.description.unwrap_or_default(),
        timezone: p.timezone,
        has_accent: p.accent.is_some(),
        accent: p.accent.unwrap_or_else(|| "#2e5bff".into()),
        logo: p.logo_asset.map(|id| format!("/assets/{id}")),
        error,
        private: p.private,
        oidc: st.auth.is_some(),
        viewers: p.access.viewers.join("\n"),
        networks: p
            .access
            .networks
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        has_password: p.access.password_hash.is_some(),
        smtp: yasp_notify::worker::smtp_configured(&st.db).await?,
        custom_css: p.custom_css.clone().unwrap_or_default(),
        header_html: p.header_html.clone().unwrap_or_default(),
        footer_html: p.footer_html.clone().unwrap_or_default(),
        email_footer: p.email_footer.clone().unwrap_or_default(),
        email_from: p.email_from.clone().unwrap_or_default(),
        reply_to: p.reply_to.clone().unwrap_or_default(),
        metrics: metric_lines,
        monitors: monitor_choices,
        indexable: p.indexable,
        seo_title: p.seo_title.clone().unwrap_or_default(),
        favicon: p.favicon_asset.map(|id| format!("/assets/{id}")),
        og_image: p.og_asset.map(|id| format!("/assets/{id}")),
        local_root: if p.is_default {
            String::new()
        } else {
            format!("/p/{}", p.slug)
        },
        snippets: snippets(&address, &snippet_name),
        example_slug,
        base: address.clone(),
    })
}

async fn respond(
    st: &AppState,
    user: &CurrentUser,
    id: Option<&Path<String>>,
    notice: Option<String>,
    error: Option<String>,
) -> Response {
    let invalid = error.is_some();
    match tpl(st, user, id, notice, error).await {
        Ok(t) if invalid => render_invalid(&t),
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn show(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    Query(n): Query<Notice>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    respond(&st, &user, id.as_ref(), n.ok, None).await
}

async fn save(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        let name = form.text("name").unwrap_or_default();
        // the description is edited under "Search and sharing"; keep it unless sent
        let description = if form.get("description").is_some() {
            form.text("description")
        } else {
            p.description.clone()
        };
        let timezone = form.text("timezone").unwrap_or_else(|| "UTC".into());
        pages::update_basics(&st.db, p.id, &name, description.as_deref(), &timezone, now).await?;
        if let Some(lang) = form.get("language") {
            let lang = if lang == "auto" {
                "auto"
            } else {
                crate::i18n::supported(lang).unwrap_or("en")
            };
            pages::set_language(&st.db, p.id, lang, now).await?;
        }
        if let Some(theme) = form.get("theme") {
            pages::set_theme(&st.db, p.id, theme, now).await?;
        }
        let accent = if form.checked("use_accent") {
            form.text("accent")
        } else {
            None
        };
        pages::update_branding(&st.db, p.id, accent.as_deref(), None, now).await
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Status page saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn upload_logo(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    mut multipart: Multipart,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let mut bytes = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("logo") {
            match field.bytes().await {
                Ok(b) => bytes = Some(b.to_vec()),
                Err(_) => {
                    return respond(
                        &st,
                        &user,
                        id.as_ref(),
                        None,
                        Some(format!(
                            "the image must be at most {} KB",
                            assets::MAX_BYTES / 1024
                        )),
                    )
                    .await;
                }
            }
        }
    }
    let Some(bytes) = bytes.filter(|b| !b.is_empty()) else {
        return respond(
            &st,
            &user,
            id.as_ref(),
            None,
            Some("choose an image to upload".into()),
        )
        .await;
    };
    let now = yasp_db::now_ms();
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        let a = assets::put(&st.db, bytes, now).await?;
        pages::update_branding(&st.db, p.id, p.accent.as_deref(), Some(Some(a.id)), now).await?;
        if let Some(old) = p.logo_asset {
            assets::delete(&st.db, old).await?;
        }
        Ok::<_, yasp_db::Error>(())
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Logo updated"),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn remove_logo(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        pages::update_branding(&st.db, p.id, p.accent.as_deref(), Some(None), now).await?;
        if let Some(old) = p.logo_asset {
            assets::delete(&st.db, old).await?;
        }
        Ok::<_, yasp_db::Error>(())
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Logo removed"),
        Err(e) => internal_error(e),
    }
}

async fn save_access(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let private = form.get("visibility") == Some("private");
    let groups: Vec<String> = form
        .text("groups")
        .unwrap_or_default()
        .split(',')
        .map(|g| g.trim().to_owned())
        .filter(|g| !g.is_empty())
        .collect();
    let mut access = p.access.clone();
    match pages::Access::parse_viewers(form.get("viewers").unwrap_or("")) {
        Ok(v) => access.viewers = v,
        Err(e) => return respond(&st, &user, id.as_ref(), None, Some(e.to_string())).await,
    }
    match pages::Access::parse_networks(form.get("networks").unwrap_or("")) {
        Ok(n) => access.networks = n,
        Err(e) => return respond(&st, &user, id.as_ref(), None, Some(e.to_string())).await,
    }
    let new_password = form.get("page_password").unwrap_or("").to_owned();
    if form.get("clear_password").is_some() {
        access.password_hash = None;
    } else if !new_password.is_empty() {
        if new_password.chars().count() < 8 {
            return respond(
                &st,
                &user,
                id.as_ref(),
                None,
                Some("The page password needs at least 8 characters".into()),
            )
            .await;
        }
        match tokio::task::spawn_blocking(move || yasp_crypto::password::hash(&new_password)).await
        {
            Ok(Ok(h)) => access.password_hash = Some(h),
            Ok(Err(e)) => return internal_error(e),
            Err(e) => return internal_error(e),
        }
    }
    if let Err(e) = pages::set_allowed_groups(&st.db, p.id, &groups).await {
        return internal_error(e);
    }
    if let Err(e) = pages::set_access(&st.db, p.id, &access, now).await {
        return internal_error(e);
    }
    match pages::update_access(
        &st.db,
        p.id,
        private,
        p.allow_subscribe,
        p.hold_seconds,
        now,
    )
    .await
    {
        Ok(()) => done(
            &back(id.as_ref()),
            if private {
                "Saved: the status page is private"
            } else {
                "The status page is public again"
            },
        ),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&back(id.as_ref()), &msg),
            Err(r) => r,
        },
    }
}

async fn save_customise(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let field = |k: &str| form.get(k).map(str::to_owned);
    let c = pages::Customisation {
        custom_css: field("custom_css"),
        header_html: field("header_html"),
        footer_html: field("footer_html"),
        email_footer: field("email_footer"),
        email_from: field("email_from"),
        reply_to: field("reply_to"),
    };
    match pages::set_customisation(&st.db, p.id, &c, yasp_db::now_ms()).await {
        Ok(()) => done(&back(id.as_ref()), "Custom code and emails saved"),
        Err(yasp_db::Error::Invalid { field, reason }) => {
            respond(
                &st,
                &user,
                id.as_ref(),
                None,
                Some(format!("{field}: {reason}")),
            )
            .await
        }
        Err(e) => internal_error(e),
    }
}

async fn add_metric(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    use yasp_db::repo::metrics::{self, MetricDef, Source};
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let source = match form.get("source").unwrap_or("push") {
        "push" => Source::Push,
        m => match m.parse() {
            Ok(mid) => Source::Monitor(mid),
            Err(_) => {
                return respond(
                    &st,
                    &user,
                    id.as_ref(),
                    None,
                    Some("Pick where the numbers come from".into()),
                )
                .await;
            }
        },
    };
    let def = MetricDef {
        name: form.text("metric_name").unwrap_or_default(),
        unit: form.text("unit").unwrap_or_else(|| {
            if matches!(source, Source::Monitor(_)) {
                "ms".into()
            } else {
                String::new()
            }
        }),
        decimals: form
            .get("decimals")
            .and_then(|d| d.parse().ok())
            .unwrap_or(0),
        source,
    };
    match metrics::create(&st.db, p.id, &def, yasp_db::now_ms()).await {
        Ok(_) => done(&back(id.as_ref()), "Metric added"),
        Err(yasp_db::Error::Invalid { field, reason }) => {
            respond(
                &st,
                &user,
                id.as_ref(),
                None,
                Some(format!("{field}: {reason}")),
            )
            .await
        }
        Err(e) => internal_error(e),
    }
}

async fn delete_metric(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let Some(mid) = form
        .get("metric")
        .and_then(|m| m.parse::<uuid::Uuid>().ok())
    else {
        return crate::public_not_found();
    };
    // only a metric of this page
    match yasp_db::repo::metrics::get(&st.db, mid).await {
        Ok(Some(m)) if m.page_id == p.id => {}
        Ok(_) => return crate::public_not_found(),
        Err(e) => return internal_error(e),
    }
    match yasp_db::repo::metrics::delete(&st.db, mid).await {
        Ok(_) => done(&back(id.as_ref()), "Metric removed"),
        Err(e) => internal_error(e),
    }
}

async fn save_seo(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let indexable = form.get("indexing") != Some("hide");
    let result = async {
        pages::update_seo(
            &st.db,
            p.id,
            indexable,
            form.text("seo_title").as_deref(),
            now,
        )
        .await?;
        pages::update_basics(
            &st.db,
            p.id,
            &p.name,
            form.text("description").as_deref(),
            &p.timezone,
            now,
        )
        .await
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Search and sharing settings saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

#[derive(serde::Deserialize)]
struct ImageQuery {
    kind: String,
}

fn image_kind(k: &str) -> Option<pages::Image> {
    match k {
        "favicon" => Some(pages::Image::Favicon),
        "social" => Some(pages::Image::Social),
        _ => None,
    }
}

async fn upload_image(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    Query(q): Query<ImageQuery>,
    mut multipart: Multipart,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(which) = image_kind(&q.kind) else {
        return crate::public_not_found();
    };
    let mut bytes = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("image") {
            match field.bytes().await {
                Ok(b) => bytes = Some(b.to_vec()),
                Err(_) => {
                    return respond(
                        &st,
                        &user,
                        id.as_ref(),
                        None,
                        Some(format!(
                            "the image must be at most {} KB",
                            assets::MAX_BYTES / 1024
                        )),
                    )
                    .await;
                }
            }
        }
    }
    let Some(bytes) = bytes.filter(|b| !b.is_empty()) else {
        return respond(
            &st,
            &user,
            id.as_ref(),
            None,
            Some("choose an image to upload".into()),
        )
        .await;
    };
    let now = yasp_db::now_ms();
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        let a = assets::put(&st.db, bytes, now).await?;
        if let Some(old) = pages::set_image(&st.db, p.id, which, Some(a.id), now).await? {
            assets::delete(&st.db, old).await?;
        }
        Ok::<_, yasp_db::Error>(())
    }
    .await;
    match result {
        Ok(()) => done(
            &back(id.as_ref()),
            if which == pages::Image::Favicon {
                "Favicon updated"
            } else {
                "Link preview image updated"
            },
        ),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn remove_image(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    Query(q): Query<ImageQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(which) = image_kind(&q.kind) else {
        return crate::public_not_found();
    };
    let now = yasp_db::now_ms();
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        if let Some(old) = pages::set_image(&st.db, p.id, which, None, now).await? {
            assets::delete(&st.db, old).await?;
        }
        Ok::<_, yasp_db::Error>(())
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Image removed"),
        Err(e) => internal_error(e),
    }
}

// ------------------------------------------------------------------ the page list ---

struct PageLine {
    id: String,
    name: String,
    address: String,
    is_default: bool,
    private: bool,
    components: usize,
}

#[derive(Template)]
#[template(path = "admin/pages.html")]
struct PagesTpl {
    nav: Nav,
    lines: Vec<PageLine>,
}

async fn list_pages(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(n): Query<Notice>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let built: yasp_db::Result<Vec<PageLine>> = async {
        pages::ensure_default(&st.db, yasp_db::now_ms()).await?;
        let mut out = Vec::new();
        for p in pages::list(&st.db).await? {
            out.push(PageLine {
                id: p.id.to_string(),
                address: crate::public::page_base(&p),
                components: pages::component_ids(&st.db, &p).await?.len(),
                name: p.name,
                is_default: p.is_default,
                private: p.private,
            });
        }
        Ok(out)
    }
    .await;
    match built {
        Ok(lines) => render(&PagesTpl {
            nav: Nav::new(&user, "page", n.ok),
            lines,
        }),
        Err(e) => internal_error(e),
    }
}

async fn create_page(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let name = form.text("name").unwrap_or_default();
    let slug = form
        .text("slug")
        .unwrap_or_else(|| yasp_db::repo::slugify(&name));
    match pages::create(&st.db, &name, &slug, yasp_db::now_ms()).await {
        Ok(p) => done(
            &format!("/admin/pages/{}", p.id),
            "Page added; choose its components below",
        ),
        Err(e) => match user_error(e) {
            Ok(msg) => done("/admin/pages", &msg),
            Err(r) => r,
        },
    }
}

async fn save_address(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        let slug = if p.is_default {
            p.slug.clone()
        } else {
            form.text("slug").unwrap_or_else(|| p.slug.clone())
        };
        pages::update_address(&st.db, p.id, &slug, form.text("domain").as_deref(), now).await
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Address saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn save_components(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        if p.is_default {
            return Err(yasp_db::Error::Invalid {
                field: "components",
                reason: "the main page shows every component".into(),
            });
        }
        let ids: Vec<yasp_model::ComponentId> = form
            .all("component")
            .iter()
            .filter_map(|c| c.parse().ok())
            .collect();
        pages::set_components(&st.db, p.id, &ids).await
    }
    .await;
    match result {
        Ok(()) => done(&back(id.as_ref()), "Components saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn delete_page(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let result = async {
        let p = target(&st, id.as_ref()).await?;
        pages::delete(&st.db, p.id).await
    }
    .await;
    match result {
        Ok(_) => done("/admin/pages", "Page deleted"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&back(id.as_ref()), &msg),
            Err(r) => r,
        },
    }
}

async fn save_static(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let t = yasp_db::repo::static_copy::Target {
        enabled: form.checked("enabled"),
        endpoint: form
            .text("endpoint")
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_owned(),
        region: form.text("region").unwrap_or_else(|| "auto".into()),
        bucket: form.text("bucket").unwrap_or_default(),
        prefix: form
            .text("prefix")
            .unwrap_or_default()
            .trim_matches('/')
            .to_owned(),
        access_key: form.text("access_key").unwrap_or_default(),
        path_style: form.checked("path_style"),
        requested: true,
        ..Default::default()
    };
    let res = yasp_db::repo::static_copy::save(
        &st.db,
        &st.keyring,
        p.id,
        t,
        form.text("secret").as_deref(),
        yasp_db::now_ms(),
    )
    .await;
    match res {
        Ok(()) => done(
            &back(id.as_ref()),
            "Static copy saved; it publishes within a minute",
        ),
        Err(e) => match user_error(e) {
            Ok(msg) => respond(&st, &user, id.as_ref(), None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn publish_static(
    State(st): State<AppState>,
    user: CurrentUser,
    id: Option<Path<String>>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match target(&st, id.as_ref()).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    match yasp_db::repo::static_copy::request(&st.db, &st.keyring, p.id, yasp_db::now_ms()).await {
        Ok(()) => done(&back(id.as_ref()), "Publishing within 15 seconds"),
        Err(e) => internal_error(e),
    }
}

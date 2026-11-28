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
            .route("/seo", post(save_seo))
            .route("/image", post(upload_image))
            .route("/image/remove", post(remove_image))
            .route("/logo/remove", post(remove_logo))
            .route("/address", post(save_address))
            .route("/components", post(save_components))
            .route("/delete", post(delete_page))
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
    indexable: bool,
    seo_title: String,
    favicon: Option<String>,
    og_image: Option<String>,
    base: String,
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
    // a certificate from yasp's built-in HTTPS, if it issued one for this domain
    let cert = match &p.custom_domain {
        Some(d) => yasp_db::repo::settings::get::<_, serde_json::Value>(&st.db, "tls.acme")
            .await?
            .and_then(|v| v["certs"][d.as_str()]["not_after"].as_i64())
            .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
            .map(|t| t.strftime("%Y-%m-%d").to_string()),
        None => None,
    };
    Ok(PageTpl {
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
        indexable: p.indexable,
        seo_title: p.seo_title.clone().unwrap_or_default(),
        favicon: p.favicon_asset.map(|id| format!("/assets/{id}")),
        og_image: p.og_asset.map(|id| format!("/assets/{id}")),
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
    if let Err(e) = pages::set_allowed_groups(&st.db, p.id, &groups).await {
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
                "The status page is now private: only signed-in dashboard users can see it"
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

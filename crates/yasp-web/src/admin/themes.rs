//! Status pages → Themes: installing a theme from a file, and removing it (theme
//! specification, section 12.7). Picking a theme for a page stays on the page's settings.

use askama::Template;
use axum::Router;
use axum::extract::{Multipart, Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::{pages, themes};
use yasp_model::Role;

use super::{Nav, Notice, done, render, render_invalid, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/themes", get(list))
        .route("/themes/install", post(install))
        .route("/themes/{id}/delete", post(delete))
}

/// An installed theme, as listed.
struct Line {
    id: String,
    name: String,
    version: String,
    description: String,
    installed: String,
    /// The pages using it, by name.
    used_by: Vec<String>,
    revoked: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/themes.html")]
struct ThemesTpl {
    nav: Nav,
    lines: Vec<Line>,
    /// After a failed upload: the file's name and what's wrong with it.
    problems: Option<(String, Vec<String>)>,
    can_install: bool,
    max_kb: usize,
}

async fn page(
    st: &AppState,
    user: &CurrentUser,
    notice: Option<String>,
    problems: Option<(String, Vec<String>)>,
) -> yasp_db::Result<ThemesTpl> {
    let all_pages = pages::list(&st.db).await?;
    let lines = themes::list(&st.db)
        .await?
        .into_iter()
        .map(|t| Line {
            used_by: all_pages
                .iter()
                .filter(|p| p.theme == t.id)
                .map(|p| p.name.clone())
                .collect(),
            installed: when(t.installed_at),
            id: t.id,
            name: t.name,
            version: t.version,
            description: t.description,
            revoked: t.revoked,
        })
        .collect();
    Ok(ThemesTpl {
        nav: Nav::new(user, "page", notice),
        lines,
        problems,
        can_install: user.role >= Role::Admin && !user.demo,
        max_kb: crate::installed::MAX_ARCHIVE / 1024,
    })
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match page(&st, &user, n.ok, None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn install(
    State(st): State<AppState>,
    user: CurrentUser,
    mut multipart: Multipart,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let mut upload = None;
    let mut too_big = false;
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("theme") {
            let name = field.file_name().unwrap_or("theme.zip").to_owned();
            match field.bytes().await {
                Ok(b) if b.len() <= crate::installed::MAX_ARCHIVE => upload = Some((name, b)),
                _ => too_big = true,
            }
        }
    }
    let failed = |name: String, problems: Vec<String>| async {
        match page(&st, &user, None, Some((name, problems))).await {
            Ok(t) => render_invalid(&t),
            Err(e) => internal_error(e),
        }
    };
    let Some((name, bytes)) = upload.filter(|(_, b)| !b.is_empty()) else {
        let why = if too_big {
            format!(
                "The file is larger than {} KB. A theme is a few small files; check that it's the theme folder you zipped.",
                crate::installed::MAX_ARCHIVE / 1024
            )
        } else {
            "Choose a zipped theme folder to upload.".to_owned()
        };
        return failed(String::new(), vec![why]).await;
    };
    match crate::installed::install(&st, &bytes, &name, "file", Some(user.user_id)).await {
        Ok(t) => done(
            "/admin/themes",
            &format!(
                "Installed {} {}. Pick it for a page under its settings.",
                t.name, t.version
            ),
        ),
        Err(problems) => failed(name, problems).await,
    }
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match themes::delete(&st.db, &id, yasp_db::now_ms()).await {
        Ok(true) => {
            crate::installed::forget(&id);
            done(
                "/admin/themes",
                "Removed. Pages that used it are back on the default theme.",
            )
        }
        Ok(false) => done("/admin/themes", "That theme was already removed."),
        Err(e) => internal_error(e),
    }
}

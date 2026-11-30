//! Private status pages. A visitor gets in by any one of:
//!
//! - visiting from one of the page's allowed networks;
//! - a page sign-in (a viewer's email link, or the page password; see [`crate::access`]);
//! - a dashboard sign-in (any role), or, when the page names allowed groups, an admin or a
//!   member of one of those groups.
//!
//! Everyone else is sent to sign in and comes back to the page they asked for. Feeds and
//! subscriptions are off, and responses are never stored by shared caches.

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};

use crate::AppState;

/// Guards the public page routes when the page is private.
pub(crate) async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let page = match crate::public::load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !page.private {
        return next.run(req).await;
    }
    let path = req.uri().path().to_owned();
    let root = crate::public::current().map(|c| c.root).unwrap_or_default();
    let tail = path.strip_prefix(&root).unwrap_or(&path).to_owned();
    // feeds, subscriptions and the Statuspage API don't exist for a private page
    if tail.ends_with(".atom")
        || tail.ends_with(".rss")
        || tail.ends_with(".ics")
        || ["/api/v2/", "/subscribe", "/s/", "/push/"]
            .iter()
            .any(|p| tail.starts_with(p))
    {
        return crate::public_not_found();
    }
    if crate::access::is_open_path(&tail) {
        return no_store(next.run(req).await);
    }
    let from_network = !page.access.networks.is_empty()
        && crate::client::ip(
            req.headers(),
            req.extensions(),
            &st.probe_api.trusted_proxies,
        )
        .is_some_and(|ip| page.access.admits_ip(ip));
    if from_network || crate::access::granted(&st, &page, req.headers()) {
        return no_store(next.run(req).await);
    }
    let back = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let q: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &back)
        .finish();
    // the page's own sign-in, when it offers more than the dashboard's
    let own_way = !page.access.viewers.is_empty() || page.access.password_hash.is_some();
    let Some(auth) = st.auth.as_ref() else {
        if own_way {
            return Redirect::to(&format!("{root}/access?{q}")).into_response();
        }
        return crate::pages::page(
            StatusCode::FORBIDDEN,
            "This status page is private",
            "Sign-in isn't configured on this server, so nobody can see it.",
        );
    };
    // a demo visitor is nobody in particular: private pages treat them as signed out
    let signed_in = crate::auth::session::current_user(&st, auth, req.headers())
        .await
        .map(|u| u.filter(|u| !u.demo));
    match signed_in {
        Ok(Some(user)) => {
            // a page limited to some groups: admins, and members of one of them
            if !page.allowed_groups.is_empty() && user.role != yasp_model::Role::Admin {
                let mine = match yasp_db::repo::users::groups(&st.db, user.user_id).await {
                    Ok(g) => g,
                    Err(e) => return crate::auth::internal_error(e),
                };
                if !page.allowed_groups.iter().any(|g| mine.contains(g)) {
                    return crate::pages::page(
                        StatusCode::FORBIDDEN,
                        "You don't have access to this status page",
                        "It's limited to some groups in your identity provider. Ask an admin to add you to one of them.",
                    );
                }
            }
        }
        Ok(None) if own_way => {
            return Redirect::to(&format!("{root}/access?{q}")).into_response();
        }
        Ok(None) => return Redirect::to(&format!("/admin/login?{q}")).into_response(),
        Err(r) => return r,
    }
    no_store(next.run(req).await)
}

fn no_store(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert("x-robots-tag", HeaderValue::from_static("noindex"));
    h.remove(header::ETAG);
    res
}

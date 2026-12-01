//! Atom and RSS feeds: one entry per published incident or maintenance window,
//! with the full timeline as content. Entry ids are `tag:` URIs built from the incident's
//! creation date and UUID, so they never change, and readers never show an edited incident as
//! new.

use atom_syndication as atom;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use yasp_db::repo::components;
use yasp_db::repo::incidents::{self, Incident};
use yasp_model::{ComponentId, UnixMs};

use crate::AppState;

const MAX_ENTRIES: usize = 50;
const DAY_MS: i64 = 86_400_000;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/feed.atom", get(site_atom))
        .route("/feed.rss", get(site_rss))
        .route("/maintenance.ics", get(maintenance_ics))
        .route("/components/{slug}/feed.atom", get(component_atom))
        .route("/components/{slug}/feed.rss", get(component_rss))
}

struct Item {
    id: String,
    title: String,
    link: String,
    published: UnixMs,
    updated: UnixMs,
    html: String,
}

fn ts(ms: UnixMs) -> jiff::Timestamp {
    jiff::Timestamp::from_millisecond(ms).unwrap_or(jiff::Timestamp::UNIX_EPOCH)
}

fn rfc3339(ms: UnixMs) -> atom::FixedDateTime {
    ts(ms).to_string().parse().unwrap_or_default()
}

async fn items(st: &AppState, only: Option<ComponentId>) -> yasp_db::Result<(String, Vec<Item>)> {
    let page = crate::public::load_page(st).await.ok();
    let base = page
        .as_ref()
        .map_or_else(|| st.probe_api.base_url.clone(), crate::public::page_base);
    let host = url::Url::parse(&base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "localhost".into());
    let now = yasp_db::now_ms();
    let mut list: Vec<Incident> =
        incidents::between(&st.db, now - 400 * DAY_MS, UnixMs::MAX).await?;
    if let Some(p) = &page {
        let mem = crate::public::members(st, p).await?;
        list.retain(|i| crate::public::shows(mem.as_ref(), i));
    }
    if let Some(c) = only {
        list.retain(|i| i.components.iter().any(|(id, _)| *id == c));
    }
    list.truncate(MAX_ENTRIES);
    let mut out = Vec::with_capacity(list.len());
    for i in list {
        let updates = incidents::updates(&st.db, i.id).await?;
        let updated = updates
            .iter()
            .map(|u| u.display_at)
            .max()
            .unwrap_or(i.updated_at)
            .max(i.updated_at);
        let mut html = String::new();
        if let (Some(s), Some(e)) = (i.scheduled_start, i.scheduled_end) {
            html.push_str(&format!(
                "<p><strong>Scheduled</strong> {} – {}</p>",
                ts(s),
                ts(e)
            ));
        }
        for u in updates.iter().rev() {
            html.push_str(&format!(
                "<p><strong>{}</strong> · {}</p>{}",
                crate::pages::esc(&u.status.replace('_', " ")),
                ts(u.display_at),
                crate::public::markdown(&u.body_md)
            ));
        }
        let date = ts(i.created_at).strftime("%Y-%m-%d").to_string();
        out.push(Item {
            id: format!("tag:{host},{date}:incident/{}", i.id),
            title: format!(
                "{}: {}",
                if i.kind == yasp_model::IncidentKind::Maintenance {
                    "Maintenance"
                } else {
                    "Incident"
                },
                i.title
            ),
            link: format!("{base}/incidents/{}", i.id),
            published: i.created_at,
            updated,
            html,
        });
    }
    Ok((base, out))
}

async fn page_name(st: &AppState) -> String {
    crate::public::load_page(st)
        .await
        .map_or_else(|_| "Status".into(), |p| p.name)
}

fn respond(headers: &HeaderMap, body: String, content_type: &'static str) -> Response {
    let tag = format!(
        "\"{}\"",
        &yasp_crypto::token::sha256_hex(body.as_bytes())[..32]
    );
    let fresh = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == tag));
    let mut res = if fresh {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response()
    };
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&tag) {
        h.insert(header::ETAG, v);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    res
}

fn atom_feed(title: &str, base: &str, self_path: &str, items: Vec<Item>) -> String {
    let updated = items.iter().map(|i| i.updated).max().unwrap_or(0);
    let entries = items
        .into_iter()
        .map(|i| {
            atom::EntryBuilder::default()
                .id(i.id)
                .title(i.title)
                .updated(rfc3339(i.updated))
                .published(Some(rfc3339(i.published)))
                .links(vec![
                    atom::LinkBuilder::default()
                        .href(i.link)
                        .rel("alternate")
                        .build(),
                ])
                .content(Some(
                    atom::ContentBuilder::default()
                        .content_type(Some("html".into()))
                        .value(Some(i.html))
                        .build(),
                ))
                .build()
        })
        .collect::<Vec<_>>();
    atom::FeedBuilder::default()
        .id(format!("{base}{self_path}"))
        .title(title.to_owned())
        .updated(rfc3339(updated))
        .links(vec![
            atom::LinkBuilder::default()
                .href(format!("{base}{self_path}"))
                .rel("self")
                .build(),
            atom::LinkBuilder::default()
                .href(format!("{base}/"))
                .rel("alternate")
                .build(),
        ])
        .entries(entries)
        .build()
        .to_string()
}

fn rss_feed(title: &str, base: &str, items: Vec<Item>) -> String {
    let items = items
        .into_iter()
        .map(|i| {
            rss::ItemBuilder::default()
                .title(Some(i.title))
                .link(Some(i.link))
                .guid(Some(
                    rss::GuidBuilder::default()
                        .value(i.id)
                        .permalink(false)
                        .build(),
                ))
                .pub_date(Some(
                    ts(i.updated)
                        .strftime("%a, %d %b %Y %H:%M:%S +0000")
                        .to_string(),
                ))
                .description(Some(i.html))
                .build()
        })
        .collect::<Vec<_>>();
    rss::ChannelBuilder::default()
        .title(title.to_owned())
        .link(format!("{base}/"))
        .description(format!("Incidents and maintenance for {title}"))
        .items(items)
        .build()
        .to_string()
}

async fn find_component(
    st: &AppState,
    slug: &str,
) -> Result<Option<(ComponentId, String)>, Response> {
    Ok(components::list(&st.db)
        .await
        .map_err(crate::auth::internal_error)?
        .into_iter()
        .find(|c| c.def.slug == slug)
        .map(|c| (c.id, c.def.name)))
}

async fn site_atom(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match items(&st, None).await {
        Ok((base, items)) => respond(
            &headers,
            atom_feed(&page_name(&st).await, &base, "/feed.atom", items),
            "application/atom+xml; charset=utf-8",
        ),
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn site_rss(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match items(&st, None).await {
        Ok((base, items)) => respond(
            &headers,
            rss_feed(&page_name(&st).await, &base, items),
            "application/rss+xml; charset=utf-8",
        ),
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn component_atom(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(crate::params::Slug { slug }): Path<crate::params::Slug>,
) -> Response {
    let Ok(Some((id, name))) = find_component(&st, &slug).await else {
        return crate::public_not_found();
    };
    match items(&st, Some(id)).await {
        Ok((base, items)) => {
            let title = format!("{}: {name}", page_name(&st).await);
            respond(
                &headers,
                atom_feed(
                    &title,
                    &base,
                    &format!("/components/{slug}/feed.atom"),
                    items,
                ),
                "application/atom+xml; charset=utf-8",
            )
        }
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn component_rss(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(crate::params::Slug { slug }): Path<crate::params::Slug>,
) -> Response {
    let Ok(Some((id, name))) = find_component(&st, &slug).await else {
        return crate::public_not_found();
    };
    match items(&st, Some(id)).await {
        Ok((base, items)) => respond(
            &headers,
            rss_feed(&format!("{}: {name}", page_name(&st).await), &base, items),
            "application/rss+xml; charset=utf-8",
        ),
        Err(e) => crate::auth::internal_error(e),
    }
}

// ----------------------------------------------------------------------- calendar ---

/// Escapes an iCalendar TEXT value (RFC 5545 §3.3.11).
fn ics_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace("\r\n", "\\n")
        .replace('\n', "\\n")
        .replace('\r', "")
}

/// Folds a content line at 75 octets (RFC 5545 §3.1), never inside a UTF-8 character.
fn ics_line(out: &mut String, line: &str) {
    let mut width = 0;
    for c in line.chars() {
        let n = c.len_utf8();
        if width + n > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += n;
    }
    out.push_str("\r\n");
}

fn ics_time(ms: UnixMs) -> String {
    ts(ms).strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// The page's maintenance windows as a calendar people can subscribe to: upcoming ones and
/// those of the last 90 days. Cancelled windows stay, marked cancelled, so calendars remove
/// them.
async fn maintenance_ics(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let page = match crate::public::load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let build = async {
        let base = crate::public::page_base(&page);
        let host = url::Url::parse(&base)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "localhost".into());
        let now = yasp_db::now_ms();
        let mem = crate::public::members(&st, &page).await?;
        let names: std::collections::HashMap<ComponentId, String> = components::list(&st.db)
            .await?
            .into_iter()
            .map(|c| (c.id, c.def.name))
            .collect();
        let mut out = String::new();
        for l in [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//yasp//status page//EN",
            "CALSCALE:GREGORIAN",
            "METHOD:PUBLISH",
        ] {
            ics_line(&mut out, l);
        }
        let cal = format!("{} maintenance", page.name);
        ics_line(&mut out, &format!("X-WR-CALNAME:{}", ics_text(&cal)));
        ics_line(&mut out, &format!("NAME:{}", ics_text(&cal)));
        ics_line(&mut out, "REFRESH-INTERVAL;VALUE=DURATION:PT1H");
        ics_line(&mut out, "X-PUBLISHED-TTL:PT1H");
        let mut list: Vec<Incident> = incidents::between(&st.db, now - 90 * DAY_MS, UnixMs::MAX)
            .await?
            .into_iter()
            .filter(|i| {
                i.kind == yasp_model::IncidentKind::Maintenance
                    && i.published_at.is_some()
                    && i.scheduled_start.is_some()
                    && i.scheduled_end.is_some()
                    && crate::public::shows(mem.as_ref(), i)
            })
            .collect();
        list.sort_by_key(|i| i.scheduled_start);
        for i in list.iter().take(200) {
            let (Some(start), Some(end)) = (i.scheduled_start, i.scheduled_end) else {
                continue;
            };
            let affected: Vec<&str> = i
                .components
                .iter()
                .filter_map(|(c, _)| names.get(c).map(String::as_str))
                .collect();
            let mut parts = Vec::new();
            if let Some(u) = incidents::updates(&st.db, i.id).await?.first() {
                let text = crate::public::markdown_text(&u.body_md);
                if !text.is_empty() {
                    parts.push(text);
                }
            }
            if !affected.is_empty() {
                parts.push(format!("Affects: {}", affected.join(", ")));
            }
            let link = format!("{base}/incidents/{}", i.id);
            parts.push(link.clone());
            let desc = parts.join("\n\n");
            let cancelled =
                i.phase == incidents::Phase::Maintenance(yasp_model::MaintenanceStatus::Cancelled);
            ics_line(&mut out, "BEGIN:VEVENT");
            ics_line(&mut out, &format!("UID:maintenance-{}@{host}", i.id));
            ics_line(&mut out, &format!("DTSTAMP:{}", ics_time(i.updated_at)));
            ics_line(
                &mut out,
                &format!("LAST-MODIFIED:{}", ics_time(i.updated_at)),
            );
            ics_line(
                &mut out,
                &format!("SEQUENCE:{}", (i.updated_at - i.created_at).max(0) / 1000),
            );
            ics_line(&mut out, &format!("DTSTART:{}", ics_time(start)));
            ics_line(&mut out, &format!("DTEND:{}", ics_time(end.max(start))));
            ics_line(&mut out, &format!("SUMMARY:{}", ics_text(&i.title)));
            ics_line(&mut out, &format!("DESCRIPTION:{}", ics_text(&desc)));
            ics_line(&mut out, &format!("URL:{link}"));
            ics_line(&mut out, "TRANSP:TRANSPARENT");
            ics_line(
                &mut out,
                if cancelled {
                    "STATUS:CANCELLED"
                } else {
                    "STATUS:CONFIRMED"
                },
            );
            ics_line(&mut out, "END:VEVENT");
        }
        ics_line(&mut out, "END:VCALENDAR");
        Ok::<_, yasp_db::Error>(out)
    };
    match build.await {
        Ok(body) => respond(&headers, body, "text/calendar; charset=utf-8"),
        Err(e) => crate::auth::internal_error(e),
    }
}

#[cfg(test)]
mod ics_tests {
    use super::{ics_line, ics_text};

    #[test]
    fn text_is_escaped_and_lines_folded() {
        assert_eq!(ics_text("a,b;c\\d\ne"), "a\\,b\\;c\\\\d\\ne");
        let mut out = String::new();
        let long = format!("DESCRIPTION:{}", "é".repeat(60));
        ics_line(&mut out, &long);
        for line in out.split("\r\n").filter(|l| !l.is_empty()) {
            assert!(line.len() <= 75, "{} octets", line.len());
        }
        let unfolded = out.replace("\r\n ", "");
        assert_eq!(unfolded.trim_end(), long);
    }
}

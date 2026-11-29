//! Counting page views without tracking anyone: each HTML page served bumps an in-memory
//! counter for (page, hour); [`flush`] adds the counts to the database about once a minute.
//! Obvious bots and link-preview fetchers aren't counted.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::http::HeaderMap;
use yasp_db::DatabaseConnection;
use yasp_db::repo::page_views::{self, HOUR_MS};
use yasp_model::{PageId, UnixMs};

static COUNTS: LazyLock<Mutex<HashMap<(PageId, UnixMs), i64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// User agents that aren't people reading the page.
fn is_bot(headers: &HeaderMap) -> bool {
    let Some(ua) = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
    else {
        return true;
    };
    let ua = ua.to_ascii_lowercase();
    [
        "bot",
        "crawl",
        "spider",
        "slurp",
        "preview",
        "facebookexternalhit",
        "curl/",
        "wget/",
        "python-",
        "go-http",
        "uptime",
        "monitor",
        "headless",
        "lighthouse",
        "pingdom",
    ]
    .iter()
    .any(|b| ua.contains(b))
}

/// Counts one view of `page`, unless the request looks automated.
pub(crate) fn hit(page: PageId, headers: &HeaderMap, now: UnixMs) {
    if is_bot(headers) {
        return;
    }
    if let Ok(mut map) = COUNTS.lock() {
        *map.entry((page, now - now.rem_euclid(HOUR_MS)))
            .or_default() += 1;
    }
}

/// Writes the counts gathered since the last flush. On failure they're put back.
///
/// # Errors
/// Database errors.
pub async fn flush(db: &DatabaseConnection) -> yasp_db::Result<()> {
    let taken: Vec<(PageId, UnixMs, i64)> = match COUNTS.lock() {
        Ok(mut map) => map.drain().map(|((p, h), n)| (p, h, n)).collect(),
        Err(_) => return Ok(()),
    };
    if taken.is_empty() {
        return Ok(());
    }
    if let Err(e) = page_views::add(db, &taken).await {
        if let Ok(mut map) = COUNTS.lock() {
            for (p, h, n) in taken {
                *map.entry((p, h)).or_default() += n;
            }
        }
        return Err(e);
    }
    Ok(())
}

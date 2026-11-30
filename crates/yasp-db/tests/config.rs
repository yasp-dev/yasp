//! Configuration export/import: a round trip into an empty database reproduces the same
//! document, re-importing changes nothing, and secrets never leave.
#![allow(clippy::unwrap_used)]

mod common;

use common::TestDb;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::migrate;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::config;
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::{groups, pages, templates};
use yasp_model::*;

#[tokio::test]
async fn round_trip_is_stable_and_secret_free() {
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let a = TestDb::new().await;
    migrate::run(&a.db).await.unwrap();
    let page = pages::ensure_default(&a.db, 0).await.unwrap();
    pages::update_seo(&a.db, page.id, false, Some("Acme status"), 1)
        .await
        .unwrap();
    let mut http = HttpCheck::get("https://example.com/health");
    http.headers.push(HttpHeader {
        name: "Authorization".into(),
        value: "Bearer s3cret".into(),
        sensitive: true,
    });
    let m = monitors::create(
        &a.db,
        &kr,
        MonitorDef::new("api", "API check", CheckSpec::Http(http)),
        0,
    )
    .await
    .unwrap();
    let hb = monitors::create(
        &a.db,
        &kr,
        MonitorDef::heartbeat("backup", "Backup", 3600),
        0,
    )
    .await
    .unwrap();
    let c = components::create(&a.db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    components::set_monitors(
        &a.db,
        c.id,
        &[(m.id, DownAs::PartialOutage), (hb.id, DownAs::MajorOutage)],
    )
    .await
    .unwrap();
    let web = components::create(&a.db, ComponentDef::new("web", "Website"), 0)
        .await
        .unwrap();
    let g = groups::create(&a.db, page.id, "Core").await.unwrap();
    groups::save_layout(
        &a.db,
        page.id,
        &[g.id],
        &[(web.id, None), (c.id, Some(g.id))],
    )
    .await
    .unwrap();
    templates::save(
        &a.db,
        None,
        templates::TemplateDef {
            slug: "db".into(),
            name: "DB down".into(),
            kind: IncidentKind::Incident,
            title: "Database down".into(),
            body_md: "Looking.".into(),
            status: "investigating".into(),
            impact: Impact::Major,
            components: vec![c.id],
        },
        0,
    )
    .await
    .unwrap();

    // a second page with one component, its own domain, language and access groups
    let api_page = pages::create(&a.db, "API status", "api", 0).await.unwrap();
    pages::set_components(&a.db, api_page.id, &[c.id])
        .await
        .unwrap();
    pages::update_address(&a.db, api_page.id, "api", Some("status.api.example"), 0)
        .await
        .unwrap();
    pages::set_language(&a.db, api_page.id, "de", 0)
        .await
        .unwrap();
    pages::set_allowed_groups(&a.db, api_page.id, &["support".to_owned()])
        .await
        .unwrap();

    let exported = config::export(&a.db, 5).await.unwrap();
    assert_eq!(exported.pages.len(), 1);
    assert_eq!(exported.pages[0].components, ["api"]);
    assert_eq!(exported.pages[0].settings.language, "de");
    let text = serde_json::to_string(&exported).unwrap();
    assert!(!text.contains("s3cret"), "secrets stay home");
    assert_eq!(
        exported
            .components
            .iter()
            .map(|c| c.slug.as_str())
            .collect::<Vec<_>>(),
        ["web", "api"],
        "page order kept"
    );

    // into an empty database
    let b = TestDb::new().await;
    migrate::run(&b.db).await.unwrap();
    let report = config::import(&b.db, &kr, &exported, false, 10)
        .await
        .unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("secret header")),
        "{:?}",
        report.warnings
    );
    let again = config::export(&b.db, 11).await.unwrap();
    let strip = |c: &config::Config| {
        let mut v = serde_json::to_value(c).unwrap();
        for m in v["monitors"].as_array_mut().unwrap() {
            m["probes"] = serde_json::json!([]);
            if let Some(check) = m.get_mut("check").and_then(|c| c.as_object_mut()) {
                if let Some(h) = check.get_mut("headers").and_then(|h| h.as_array_mut()) {
                    h.retain(|x| x["sensitive"] != serde_json::json!(true));
                }
                if check
                    .get("headers")
                    .is_some_and(|h| h.as_array().is_none_or(Vec::is_empty))
                {
                    check.remove("headers");
                }
            }
        }
        v
    };
    assert_eq!(strip(&again), strip(&exported));

    // importing the same file again changes nothing
    let second = config::import(&b.db, &kr, &again, false, 12).await.unwrap();
    assert!(
        second.changes.iter().all(|c| c.action == "unchanged"),
        "{:?}",
        second.changes
    );

    // a dry run reports without changing
    let mut edited = again.clone();
    edited.components[0].description = Some("changed".into());
    let dry = config::import(&b.db, &kr, &edited, true, 13).await.unwrap();
    assert!(
        dry.changes
            .iter()
            .any(|c| c.kind == "component" && c.action == "update")
    );
    assert_eq!(
        config::export(&b.db, 14).await.unwrap().components[0].description,
        None
    );
    a.cleanup().await;
    b.cleanup().await;
}

#[tokio::test]
async fn channels_that_need_a_secret_wait_for_it() {
    use yasp_db::repo::channels::{self, ChannelConfig};
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let a = TestDb::new().await;
    migrate::run(&a.db).await.unwrap();
    channels::create_with_secret(
        &a.db,
        &kr,
        "ops-telegram",
        "Ops Telegram",
        ChannelConfig::Telegram {
            chat_id: "-1001234".into(),
        },
        Some("123:bot-token"),
        0,
    )
    .await
    .unwrap();
    let exported = config::export(&a.db, 1).await.unwrap();
    assert!(
        !serde_json::to_string(&exported)
            .unwrap()
            .contains("bot-token")
    );

    // the import used to fail here: the bot token isn't in the file
    let b = TestDb::new().await;
    migrate::run(&b.db).await.unwrap();
    let report = config::import(&b.db, &kr, &exported, false, 2)
        .await
        .unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("ops-telegram") && w.contains("bot token")),
        "{:?}",
        report.warnings
    );
    let c = channels::list(&b.db).await.unwrap().remove(0);
    assert!(!c.enabled);
    assert_eq!(c.missing_secret(), Some("bot token"));

    // it can't be turned on until it has the token
    assert!(matches!(
        channels::set_enabled(&b.db, c.id, true).await,
        Err(yasp_db::Error::Invalid { .. })
    ));
    assert!(matches!(
        channels::set_secret(&b.db, &kr, c.id, "  ", 3).await,
        Err(yasp_db::Error::Invalid { .. })
    ));
    channels::set_secret(&b.db, &kr, c.id, "123:bot-token", 3)
        .await
        .unwrap();
    channels::set_enabled(&b.db, c.id, true).await.unwrap();
    assert_eq!(
        channels::secret(&b.db, &kr, c.id).await.unwrap().as_deref(),
        Some("123:bot-token")
    );
    // replacing it keeps one secret
    channels::set_secret(&b.db, &kr, c.id, "456:new-token", 4)
        .await
        .unwrap();
    assert_eq!(
        channels::secret(&b.db, &kr, c.id).await.unwrap().as_deref(),
        Some("456:new-token")
    );
    a.cleanup().await;
    b.cleanup().await;
}

//! Installed themes: storing, replacing, serving files, and removing (pages fall back to the
//! default). Runs on SQLite, or on Postgres with YASP_TEST_DB.
#![allow(clippy::unwrap_used)]

mod common;

use common::TestDb;
use yasp_db::migrate;
use yasp_db::repo::pages::{self, THEMES};
use yasp_db::repo::themes::{self, NewTheme};

fn theme(id: &str, version: &str) -> NewTheme {
    NewTheme {
        id: id.into(),
        version: version.into(),
        name: "Aurora".into(),
        description: "Soft gradients.".into(),
        source: "file",
        sha256: "ab".repeat(32),
        manifest: "name = \"Aurora\"".into(),
        layout: serde_json::json!({ "width": "wide" }),
        css_file: format!("theme-{version}.css"),
        installed_by: None,
        files: vec![
            (
                format!("theme-{version}.css"),
                "text/css; charset=utf-8".into(),
                b":root{}".to_vec(),
            ),
            (
                "glow-1a2b.png".into(),
                "image/png".into(),
                vec![0x89, b'P', b'N', b'G'],
            ),
        ],
    }
}

#[tokio::test]
async fn installed_themes_are_stored_replaced_and_removed() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    let db = &t.db;
    let now = yasp_db::now_ms();

    // a built-in theme's id can't be taken
    assert!(
        themes::install(db, theme(THEMES[0], "1.0.0"), now)
            .await
            .is_err()
    );
    assert!(!themes::usable(db, "aurora").await.unwrap());

    let a = themes::install(db, theme("aurora", "1.0.0"), now)
        .await
        .unwrap();
    assert_eq!(a.version, "1.0.0");
    assert_eq!(a.layout["width"], "wide");
    assert!(themes::usable(db, "aurora").await.unwrap());
    assert_eq!(
        themes::file(db, "aurora", "glow-1a2b.png")
            .await
            .unwrap()
            .unwrap()
            .0,
        "image/png"
    );

    // a page can use it
    let main = pages::ensure_default(db, now).await.unwrap();
    pages::set_theme(db, main.id, "aurora", now).await.unwrap();
    assert!(pages::set_theme(db, main.id, "missing", now).await.is_err());

    // installing again replaces it, files and all
    themes::install(db, theme("aurora", "1.1.0"), now)
        .await
        .unwrap();
    let all = themes::list(db).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].version, "1.1.0");
    assert!(
        themes::file(db, "aurora", "theme-1.0.0.css")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        themes::file(db, "aurora", "theme-1.1.0.css")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        pages::get(db, main.id).await.unwrap().unwrap().theme,
        "aurora"
    );

    // removing it puts its pages back on the default theme
    assert!(themes::delete(db, "aurora", now).await.unwrap());
    assert!(!themes::delete(db, "aurora", now).await.unwrap());
    assert_eq!(
        pages::get(db, main.id).await.unwrap().unwrap().theme,
        THEMES[0]
    );
    assert!(
        themes::file(db, "aurora", "glow-1a2b.png")
            .await
            .unwrap()
            .is_none()
    );
}

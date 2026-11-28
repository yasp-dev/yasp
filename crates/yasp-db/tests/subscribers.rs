//! Subscriber repository: double opt-in, the daily mail cap, component scopes, push
//! subscriptions, suppression and purging. Runs on SQLite, or on Postgres with YASP_TEST_DB.
#![allow(clippy::unwrap_used)]

mod common;

use common::TestDb;
use yasp_db::migrate;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::pages;
use yasp_db::repo::subscribers::{self as subs, Kind, PushKeys, Subscribed};

#[tokio::test]
async fn opt_in_cap_scopes_push_and_cleanup() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    let page = pages::ensure_default(&t.db, 0).await.unwrap();
    let api = components::create(&t.db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    let web = components::create(&t.db, ComponentDef::new("web", "Website"), 0)
        .await
        .unwrap();
    let now = 1_800_000_000_000;

    assert!(matches!(
        subs::subscribe_email(&t.db, page.id, "not-an-address", &[], "en", now).await,
        Err(yasp_db::Error::Invalid { .. })
    ));
    let Subscribed::Confirm(ann) =
        subs::subscribe_email(&t.db, page.id, " Ann@Example.com", &[api.id], "en", now)
            .await
            .unwrap()
    else {
        panic!("a new address gets a confirmation mail")
    };
    assert_eq!(ann.email.as_deref(), Some("ann@example.com"));
    assert_eq!(ann.components, vec![api.id]);
    assert!(ann.confirmed_at.is_none());
    // pending addresses get nothing
    assert!(
        subs::recipients(&t.db, page.id, &[api.id])
            .await
            .unwrap()
            .is_empty()
    );

    // two more sends are allowed today, then the cap stops them
    for _ in 0..2 {
        assert!(matches!(
            subs::subscribe_email(&t.db, page.id, "ann@example.com", &[api.id], "en", now + 1)
                .await
                .unwrap(),
            Subscribed::Confirm(_)
        ));
    }
    assert_eq!(
        subs::subscribe_email(&t.db, page.id, "ann@example.com", &[], "en", now + 2)
            .await
            .unwrap(),
        Subscribed::Capped
    );
    // a day later it may send again
    assert!(matches!(
        subs::subscribe_email(
            &t.db,
            page.id,
            "ann@example.com",
            &[api.id],
            "en",
            now + subs::CONFIRM_WINDOW_MS + 5
        )
        .await
        .unwrap(),
        Subscribed::Confirm(_)
    ));

    let ann = subs::confirm(&t.db, ann.id, now + 10)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ann.confirmed_at, Some(now + 10));
    assert!(matches!(
        subs::subscribe_email(
            &t.db,
            page.id,
            "ann@example.com",
            &[],
            "en",
            now + 2 * subs::CONFIRM_WINDOW_MS
        )
        .await
        .unwrap(),
        Subscribed::Already(_)
    ));

    // a whole-page push subscriber
    let keys = PushKeys {
        endpoint: "https://push.example/abc".into(),
        p256dh: "B".repeat(87),
        auth: "a".repeat(22),
    };
    let bob = subs::upsert_push(&t.db, page.id, &keys, &[], "en", now)
        .await
        .unwrap();
    assert_eq!(bob.kind, Kind::Push);
    assert!(bob.confirmed_at.is_some());
    let again = subs::upsert_push(&t.db, page.id, &keys, &[], "en", now + 1)
        .await
        .unwrap();
    assert_eq!(again.id, bob.id, "the endpoint is the identity");
    assert!(
        subs::upsert_push(
            &t.db,
            page.id,
            &PushKeys {
                endpoint: "http://insecure".into(),
                ..keys.clone()
            },
            &[],
            "en",
            now
        )
        .await
        .is_err()
    );

    // scoping: an API incident reaches both; a website incident only the whole-page subscriber
    let ids = |v: Vec<(uuid::Uuid, Kind)>| {
        let mut v: Vec<_> = v.into_iter().map(|(i, _)| i).collect();
        v.sort();
        v
    };
    let mut both = vec![ann.id, bob.id];
    both.sort();
    assert_eq!(
        ids(subs::recipients(&t.db, page.id, &[api.id]).await.unwrap()),
        both
    );
    assert_eq!(
        ids(subs::recipients(&t.db, page.id, &[web.id]).await.unwrap()),
        vec![bob.id]
    );
    assert_eq!(
        ids(subs::recipients(&t.db, page.id, &[]).await.unwrap()),
        both,
        "page-wide events reach everyone"
    );

    subs::set_components(&t.db, ann.id, &[]).await.unwrap();
    assert_eq!(
        ids(subs::recipients(&t.db, page.id, &[web.id]).await.unwrap()),
        both
    );

    // three permanent failures suppress; unsuppress resumes
    assert!(!subs::record_failure(&t.db, ann.id, now).await.unwrap());
    assert!(!subs::record_failure(&t.db, ann.id, now).await.unwrap());
    assert!(subs::record_failure(&t.db, ann.id, now).await.unwrap());
    assert_eq!(
        ids(subs::recipients(&t.db, page.id, &[]).await.unwrap()),
        vec![bob.id]
    );
    let c = subs::counts(&t.db, page.id).await.unwrap();
    assert_eq!((c.email, c.push, c.pending, c.suppressed), (0, 1, 0, 1));
    subs::unsuppress(&t.db, ann.id).await.unwrap();
    subs::record_success(&t.db, ann.id, now).await.unwrap();
    assert_eq!(
        subs::recipients(&t.db, page.id, &[]).await.unwrap().len(),
        2
    );

    // list and search
    assert_eq!(
        subs::list(&t.db, page.id, Some("ann@"), 10, 0)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        subs::list(&t.db, page.id, None, 10, 0).await.unwrap().len(),
        2
    );

    // unconfirmed addresses are purged after 48 h; confirmed ones stay
    subs::subscribe_email(&t.db, page.id, "carl@example.com", &[], "en", now)
        .await
        .unwrap();
    assert_eq!(
        subs::purge_unconfirmed(&t.db, now + subs::PENDING_TTL_MS - 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        subs::purge_unconfirmed(&t.db, now + subs::PENDING_TTL_MS + 1)
            .await
            .unwrap(),
        1
    );

    // deleting removes component links too (FK cascade)
    assert!(subs::delete(&t.db, ann.id).await.unwrap());
    assert!(
        subs::delete_push(&t.db, "https://push.example/abc")
            .await
            .unwrap()
    );
    assert!(
        subs::list(&t.db, page.id, None, 10, 0)
            .await
            .unwrap()
            .is_empty()
    );
    t.cleanup().await;
}

//! `yasp demo-seed`: fills every screen a demo visitor opens, sends nothing, and adds
//! nothing twice.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use yasp_crypto::{Keyring, MasterKey};
use yasp_db::repo::{
    channels, components, incidents, monitors, oncall, pages, postmortems, schedules, subscribers,
};

#[derive(Debug, PartialEq, Eq)]
struct Counts {
    monitors: usize,
    components: usize,
    pages: usize,
    subscribers: u64,
    channels: usize,
    rotations: usize,
    schedules: usize,
    incidents: usize,
}

async fn counts(db: &yasp_db::DatabaseConnection) -> Counts {
    let main = pages::ensure_default(db, 0).await.unwrap();
    Counts {
        monitors: monitors::list(db).await.unwrap().len(),
        components: components::list(db).await.unwrap().len(),
        pages: pages::list(db).await.unwrap().len(),
        subscribers: subscribers::counts(db, main.id).await.unwrap().email,
        channels: channels::list(db).await.unwrap().len(),
        rotations: oncall::list(db).await.unwrap().len(),
        schedules: schedules::list(db).await.unwrap().len(),
        incidents: incidents::between(db, 0, yasp_db::now_ms())
            .await
            .unwrap()
            .len(),
    }
}

#[tokio::test]
async fn fills_the_screens_once_and_sends_nothing() {
    let path = std::env::temp_dir().join(format!("yasp-seed-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let listen: SocketAddr = "127.0.0.1:8080".parse().unwrap();

    yasp::demo::seed(&db, &kr, "http://localhost:8080", listen)
        .await
        .unwrap();
    let first = counts(&db).await;
    assert_eq!(
        first,
        Counts {
            monitors: 3,
            components: 3,
            pages: 3,
            subscribers: 7,
            channels: 2,
            rotations: 1,
            schedules: 1,
            incidents: 2,
        }
    );

    // nothing is ever sent: the sample channels are off
    assert!(
        channels::list(&db)
            .await
            .unwrap()
            .iter()
            .all(|c| !c.enabled)
    );
    // the private page is private, the EU page has its own theme
    let partners = pages::by_slug(&db, "partners").await.unwrap().unwrap();
    assert!(partners.private && partners.access.password_hash.is_some());
    assert_eq!(
        pages::by_slug(&db, "eu").await.unwrap().unwrap().theme,
        "glass"
    );
    // the past incidents are resolved, and one has a published postmortem
    let past = incidents::between(&db, 0, yasp_db::now_ms()).await.unwrap();
    assert!(past.iter().all(|i| i.resolved_at.is_some()), "{past:?}");
    let ids: Vec<_> = past.iter().map(|i| i.id).collect();
    assert_eq!(
        postmortems::published_for(&db, &ids).await.unwrap().len(),
        1
    );

    // running it again changes nothing
    yasp::demo::seed(&db, &kr, "http://localhost:8080", listen)
        .await
        .unwrap();
    assert_eq!(counts(&db).await, first);

    drop(db);
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", path.display()));
    }
}

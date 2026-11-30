//! Single-active-instance lease on both backends.
#![allow(clippy::unwrap_used)]

mod common;

use std::time::Duration;

use common::TestDb;
use yasp_db::{lease, migrate};

const TTL: Duration = Duration::from_secs(30);

#[tokio::test]
async fn lease_exclusive_renewable_and_expires() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    let db = &t.db;
    let now = 1_000_000;

    assert!(
        lease::try_acquire_at(db, "engine", "a", TTL, now)
            .await
            .unwrap()
    );
    assert!(
        !lease::try_acquire_at(db, "engine", "b", TTL, now + 1)
            .await
            .unwrap()
    );
    // holder renews
    assert!(
        lease::try_acquire_at(db, "engine", "a", TTL, now + 10_000)
            .await
            .unwrap()
    );
    // still held (renewed until now+10s+30s)
    assert!(
        !lease::try_acquire_at(db, "engine", "b", TTL, now + 35_000)
            .await
            .unwrap()
    );
    // expired: b takes over
    assert!(
        lease::try_acquire_at(db, "engine", "b", TTL, now + 40_001)
            .await
            .unwrap()
    );
    assert!(
        !lease::try_acquire_at(db, "engine", "a", TTL, now + 40_002)
            .await
            .unwrap()
    );

    // release by a non-holder is a no-op; release by the holder frees it immediately
    lease::release(db, "engine", "a").await.unwrap();
    assert!(
        !lease::try_acquire_at(db, "engine", "a", TTL, now + 40_003)
            .await
            .unwrap()
    );
    lease::release(db, "engine", "b").await.unwrap();
    assert!(
        lease::try_acquire_at(db, "engine", "a", TTL, now + 40_004)
            .await
            .unwrap()
    );
    t.cleanup().await;
}

#[tokio::test]
async fn concurrent_acquire_has_one_winner() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    let mut handles = Vec::new();
    for i in 0..8 {
        let db = t.connect_again().await;
        handles.push(tokio::spawn(async move {
            let won = lease::try_acquire(&db, "engine", &format!("h{i}"), TTL)
                .await
                .unwrap();
            db.close().await.unwrap();
            won
        }));
    }
    let mut winners = 0;
    for h in handles {
        winners += usize::from(h.await.unwrap());
    }
    assert_eq!(winners, 1);
    t.cleanup().await;
}

#[tokio::test]
async fn leases_run_on_the_database_clock() {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    // on Postgres this is the server's time; either way it's close to ours here
    let clock = lease::clock(&t.db).await.unwrap();
    assert!((clock - yasp_db::now_ms()).abs() < 60_000, "{clock}");
    assert!(lease::try_acquire(&t.db, "engine", "a", TTL).await.unwrap());
    assert!(!lease::try_acquire(&t.db, "engine", "b", TTL).await.unwrap());
    t.cleanup().await;
}

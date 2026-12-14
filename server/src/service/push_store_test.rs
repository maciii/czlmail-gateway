use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::value::RawValue;

use super::masterkey::{load_keyring, rotate_master_key};
use super::push_store::PushStore;
use crate::database;
use crate::model::PushSubscription as PushRow;
use crate::pkg::jmapserver::{EmailPushConfig, PushStore as _, PushSubscription};

fn test_key(b: u8) -> [u8; 32] {
    [b; 32]
}

fn now_secs() -> DateTime<Utc> {
    DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap()
}

#[tokio::test]
async fn push_store_round_trip_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    let ring = Arc::new(load_keyring(&db, &test_key(1)).await.unwrap());
    let mut store = PushStore::new(db.clone(), ring);
    let now = now_secs();
    let sub = PushSubscription {
        id: "Pabc".into(),
        user_id: "usr1".into(),
        credential_id: "ap1".into(),
        device_client_id: "dev".into(),
        url: "https://push.example.com/api/push/p/secret-id".into(),
        p256dh: Some(vec![0; 65]),
        auth: Some(b"0123456789abcdef".to_vec()),
        verification_code: "code".into(),
        verified: false,
        expires: now + TimeDelta::hours(1),
        types: Some(vec![]),
        email_push: Some(BTreeMap::from([(
            "a1".to_owned(),
            EmailPushConfig {
                filter: Some(RawValue::from_string(r#"{"inMailbox":"m1"}"#.to_owned()).unwrap()),
                properties: vec!["id".into()],
                urgency: "high".into(),
            },
        )])),
        created_at: now,
    };
    store.create_push(&sub).await.unwrap();
    let plain = PushSubscription {
        id: "Pdef".into(),
        user_id: "usr1".into(),
        credential_id: String::new(),
        device_client_id: "web".into(),
        url: "https://example.com/p".into(),
        p256dh: None,
        auth: None,
        verification_code: String::new(),
        verified: false,
        expires: now - TimeDelta::minutes(1),
        types: None,
        email_push: None,
        created_at: now,
    };
    store.create_push(&plain).await.unwrap();

    // The URL and auth are not stored in the clear.
    let row: PushRow = sqlx::query_as("SELECT * FROM push_subscriptions WHERE public_id = ?")
        .bind("Pabc")
        .fetch_one(&db)
        .await
        .unwrap();
    let auth = row.auth.clone().unwrap_or_default();
    assert!(
        !row.url.contains("secret-id") && !auth.contains("0123") && !auth.is_empty(),
        "stored in the clear: {row:?}"
    );

    let list = store.list_push("usr1").await.unwrap();
    assert_eq!(list.len(), 2, "list {list:?}");
    let mut got = list[0].clone();
    assert_eq!(got.url, sub.url);
    assert_eq!(got.auth, sub.auth);
    assert_eq!(got.types, Some(vec![]));
    assert_eq!(
        got.email_push.as_ref().unwrap()["a1"]
            .filter
            .as_ref()
            .unwrap()
            .get(),
        r#"{"inMailbox":"m1"}"#
    );
    assert_eq!(got.credential_id, "ap1");
    assert_eq!(got.expires, sub.expires);
    assert!(
        list[1].types.is_none() && list[1].p256dh.is_none() && list[1].email_push.is_none(),
        "keyless round trip {:?}",
        list[1]
    );

    got.verified = true;
    got.types = None;
    store.update_push(&got).await.unwrap();
    let list = store.list_push("usr1").await.unwrap();
    assert!(
        list[0].verified && list[0].types.is_none(),
        "update {:?}",
        list[0]
    );

    assert_eq!(store.push_users().await.unwrap(), ["usr1"]);

    // Both sealed columns follow a master key rotation. The masterkey tests register a
    // test table globally; it must exist when they ran first.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS test_secrets (public_id text PRIMARY KEY, password text)",
    )
    .execute(&db)
    .await
    .unwrap();
    rotate_master_key(&db, &test_key(1), &test_key(2))
        .await
        .unwrap();
    let ring2 = Arc::new(load_keyring(&db, &test_key(2)).await.unwrap());
    store = PushStore::new(db.clone(), ring2);
    let list = store.list_push("usr1").await.unwrap();
    assert_eq!(list[0].url, sub.url);
    assert_eq!(list[0].auth, sub.auth);

    assert_eq!(store.prune_expired(now).await.unwrap(), 1);
    store
        .delete_push("other", &["Pabc".to_owned()])
        .await
        .unwrap();
    assert_eq!(
        store.list_push("usr1").await.unwrap().len(),
        1,
        "deleted another user's subscription"
    );
}

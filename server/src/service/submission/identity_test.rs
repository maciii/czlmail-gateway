#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};

use super::harness_test::{HarnessOptions, args, new_harness};
use super::{IdentityError, IdentityInput, TYPE_IDENTITY};
use crate::service::upstream;

#[tokio::test]
async fn identity_methods() {
    let h = new_harness(HarnessOptions::default()).await;
    let r = h
        .api(json!([["Identity/get", {"accountId": h.acct}, "0"]]))
        .await;
    let got = args(&r[0], "Identity/get");
    let list = got["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "identities {list:?}");
    let primary = list[0].clone();
    assert!(
        primary["email"] == h.email.as_str() && primary["mayDelete"] == false,
        "primary {primary}"
    );
    let pid = primary["id"].as_str().unwrap().to_owned();
    let state = got["state"].as_str().unwrap().to_owned();

    // Signatures are stored by the gateway; the address is immutable.
    let r = h
        .api(json!([["Identity/set", {"accountId": h.acct, "update": {
            &pid: {"textSignature": "-- \nme", "name": "Me"},
        }}, "0"]]))
        .await;
    let u = args(&r[0], "Identity/set")["updated"].as_object().unwrap();
    assert_eq!(u.len(), 1, "update {r:?}");
    let r = h
        .api(json!([["Identity/set", {"accountId": h.acct, "update": {
            &pid: {"email": "other@example.org"},
        }}, "0"]]))
        .await;
    let nu = args(&r[0], "Identity/set")["notUpdated"]
        .as_object()
        .unwrap();
    assert!(nu.contains_key(&pid), "email change accepted: {r:?}");

    // Creating an address no identity covers is refused through JMAP...
    let create = json!([["Identity/set", {"accountId": h.acct, "create": {
        "n": {"email": "x@example.org", "name": "X"},
    }}, "0"]]);
    let r = h.api(create.clone()).await;
    let nc = &args(&r[0], "Identity/set")["notCreated"];
    assert_eq!(nc["n"]["type"], "forbiddenFrom", "uncovered alias: {nc}");
    // ...allowed in the admin, and then a second name for it through JMAP.
    let alias = h
        .svc
        .identities
        .create(
            &h.acct,
            &IdentityInput {
                email: Some("*@example.org".into()),
                name: Some("Org".into()),
                ..IdentityInput::default()
            },
            true,
        )
        .await
        .unwrap();
    assert!(
        alias.source == "alias" && !alias.public_id.is_empty(),
        "admin alias {alias:?}"
    );
    let r = h.api(create).await;
    let created = args(&r[0], "Identity/set")["created"]["n"].clone();

    let r = h
        .api(json!([["Identity/changes", {"accountId": h.acct, "sinceState": state}, "0"]]))
        .await;
    let ch = args(&r[0], "Identity/changes");
    assert!(
        ch["created"].as_array().unwrap().len() == 2
            && ch["updated"].as_array().unwrap().len() == 1,
        "changes {ch:?}"
    );

    // The primary identity cannot be deleted; aliases can.
    let r = h
        .api(json!([["Identity/set", {"accountId": h.acct,
            "destroy": [&pid, created["id"]]}, "0"]]))
        .await;
    let set = args(&r[0], "Identity/set");
    let d = set["destroyed"].as_array().unwrap();
    assert!(d.len() == 1 && d[0] == created["id"], "destroyed {set:?}");
    assert!(matches!(
        h.svc.identities.delete(&h.acct, &pid).await,
        Err(IdentityError::Managed)
    ));
    let views = h.svc.identities.list(&h.acct).await.unwrap();
    assert_eq!(views.len(), 2, "admin list {views:?}");
    // Identity writes were pushed.
    assert!(
        h.mgr
            .published
            .lock()
            .unwrap()
            .iter()
            .any(|(_, st)| st.contains_key(TYPE_IDENTITY))
    );
}

// Provider identities (Gmail send-as) are mirrored with ids stable per
// (account, provider key); gateway edits stay, an empty name is filled later.
#[tokio::test]
async fn provider_identities() {
    let h = new_harness(HarnessOptions::default()).await;
    let ident = |id: &str, email: &str, name: &str| upstream::Identity {
        id: id.into(),
        email: email.into(),
        name: name.into(),
        reply_to: String::new(),
        html_signature: String::new(),
        may_delete: false,
    };
    *h.fake.provider_identities.lock().unwrap() = Some(vec![
        ident("user@example.com", "user@example.com", ""),
        ident("alias@example.com", "Alias@Example.com", "Alias"),
        ident("alias@example.com", "alias@example.com", "dup"),
    ]);
    let list = h.svc.identities.list(&h.acct).await.unwrap();
    assert_eq!(list.len(), 2, "{list:?}");
    assert!(
        list.iter()
            .all(|i| i.source == "provider" && i.public_id.len() == 21)
    );
    let alias = list
        .iter()
        .find(|i| i.email == "alias@example.com")
        .unwrap();
    assert_eq!(alias.name.as_deref(), Some("Alias"));
    let user = list
        .iter()
        .find(|i| i.email == "user@example.com")
        .unwrap()
        .clone();

    // Stable ids; a name the provider now has fills an empty one.
    *h.fake.provider_identities.lock().unwrap() =
        Some(vec![ident("user@example.com", "user@example.com", "User")]);
    let list = h.svc.identities.list(&h.acct).await.unwrap();
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0].public_id, user.public_id);
    assert_eq!(list[0].name.as_deref(), Some("User"));

    // Provider identities are managed by the mailbox.
    let r = h
        .api(json!([["Identity/set", {"accountId": h.acct, "destroy": [user.public_id]}, "0"]]))
        .await;
    let nd = &args(&r[0], "Identity/set")["notDestroyed"];
    assert_eq!(nd[&user.public_id]["type"], Value::from("forbidden"));
}

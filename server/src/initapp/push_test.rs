use std::time::Duration;

use serde_json::json;

use super::testutil::{Gateway, JmapClient, OWNER_EMAIL};

/// Push subscriptions are tied to the app password that created them: revoking one
/// device's password stops pushes to that device only.
#[tokio::test]
async fn push_subscriptions_follow_app_passwords() {
    let gw = Gateway::start().await;
    let (mut adm, _) = gw.owner().await;
    let phone = adm
        .call(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Phone"})),
        )
        .await;
    let tablet = adm
        .call(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Tablet"})),
        )
        .await;
    let phone_c = JmapClient::new(&gw.base, OWNER_EMAIL, phone["password"].as_str().unwrap());
    let tablet_c = JmapClient::new(&gw.base, OWNER_EMAIL, tablet["password"].as_str().unwrap());

    for (c, device) in [(&phone_c, "phone"), (&tablet_c, "tablet")] {
        // .invalid never resolves, so the verification goes nowhere.
        let res = c
            .call(
                "PushSubscription/set",
                json!({"create": {"s": {"deviceClientId": device, "url": format!("https://push.invalid/p/{device}")}}}),
            )
            .await;
        assert!(!res["created"].is_null(), "create: {res}");
    }
    let l = tablet_c.call("PushSubscription/get", json!({})).await;
    assert_eq!(l["list"].as_array().unwrap().len(), 2, "{l}");

    adm.call(
        "DELETE",
        &format!("/api/admin/app-passwords/{}", phone["id"].as_str().unwrap()),
        None,
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let l = tablet_c.call("PushSubscription/get", json!({})).await;
        let list = l["list"].as_array().unwrap();
        if list.len() == 1 && list[0]["deviceClientId"] == "tablet" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "after revoking the phone: {l}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    gw.close().await;
}

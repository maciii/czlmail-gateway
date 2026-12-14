use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE;
use serde_json::{Value, json};

use super::*;
use crate::pkg::imaptest::sample_from;
use crate::pkg::oauthtest;

async fn api_call(
    method: reqwest::Method,
    url: &str,
    token: &str,
    body: Vec<u8>,
    content_type: &str,
) -> (u16, Value) {
    let mut req = oauthtest::http_client().request(method, url).body(body);
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    if !content_type.is_empty() {
        req = req.header("Content-Type", content_type);
    }
    let resp = req.send().await.unwrap();
    let code = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap();
    (code, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn api_send_appears_in_sent_mail() {
    let provider = Arc::new(oauthtest::Server::start().await);
    let mail = Server::new(Options {
        account: "me@gmail.test".to_owned(),
        tokens: Some(provider.clone()),
        ..Options::default()
    })
    .await;
    let api = Api::new(Some(provider.clone()), Some(&mail)).await;
    let tok = provider.issue_access_token("me@gmail.test");

    let raw = sample_from("me@gmail.test", "you@example.test", "sent via API");
    let body = serde_json::to_vec(&json!({"raw": URL_SAFE.encode(&raw)})).unwrap();
    let send_url = format!("{}/gmail/v1/users/me/messages/send", api.url());
    let (code, out) = api_call(
        reqwest::Method::POST,
        &send_url,
        &tok,
        body.clone(),
        "application/json",
    )
    .await;
    assert_eq!(code, 200, "send: {out}");
    let id = out["id"].as_str().unwrap_or_default();
    let gm_id = u64::from_str_radix(id, 16).unwrap_or_else(|e| panic!("id {id:?} is not hex: {e}"));
    let m = mail.by_gm_msg_id(gm_id);
    assert!(
        m.is_some_and(|m| mail.uid(SENT_MAIL, &m) != 0),
        "sent message not in [Gmail]/Sent Mail under the returned id"
    );

    // Media upload form.
    let (code, _) = api_call(
        reqwest::Method::POST,
        &format!(
            "{}/upload/gmail/v1/users/me/messages/send?uploadType=media",
            api.url()
        ),
        &tok,
        raw.clone(),
        "message/rfc822",
    )
    .await;
    assert!(
        code == 200 && api.sent_messages().len() == 2,
        "upload send: {code}, {} sent",
        api.sent_messages().len()
    );

    api.fail_next_send(429, "rateLimitExceeded");
    let (code, out) = api_call(
        reqwest::Method::POST,
        &send_url,
        &tok,
        body,
        "application/json",
    )
    .await;
    assert_eq!(code, 429, "injected failure: {out}");
}

#[tokio::test]
async fn api_send_as_and_auth() {
    let provider = Arc::new(oauthtest::Server::start().await);
    let mail = Server::new(Options {
        account: "me@gmail.test".to_owned(),
        ..Options::default()
    })
    .await;
    let api = Api::new(Some(provider.clone()), Some(&mail)).await;
    api.set_send_as(vec![
        SendAs {
            send_as_email: "me@gmail.test".to_owned(),
            is_primary: true,
            is_default: true,
            ..SendAs::default()
        },
        SendAs {
            send_as_email: "alias@example.test".to_owned(),
            display_name: "Alias".to_owned(),
            treat_as_alias: true,
            verification_status: "accepted".to_owned(),
            ..SendAs::default()
        },
    ]);

    let url = format!("{}/gmail/v1/users/me/settings/sendAs", api.url());
    let (code, out) = api_call(
        reqwest::Method::GET,
        &url,
        &provider.issue_access_token("me@gmail.test"),
        Vec::new(),
        "",
    )
    .await;
    let n = out["sendAs"].as_array().map_or(0, Vec::len);
    assert!(code == 200 && n == 2, "sendAs: {code} {out}");

    let (code, out) = api_call(reqwest::Method::GET, &url, "bogus", Vec::new(), "").await;
    assert_eq!(code, 401, "bad token: {out}");
    let (code, _) = api_call(
        reqwest::Method::GET,
        &url,
        &provider.issue_access_token("other@gmail.test"),
        Vec::new(),
        "",
    )
    .await;
    assert_eq!(code, 401, "token for another account");
}

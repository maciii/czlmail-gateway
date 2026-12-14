#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use axum::body::{Body, BodyDataStream};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::helpers_test::*;
use super::*;

/// An EventSource connection of alice, read the way czlmail's syncer reads it.
pub(super) struct Stream {
    body: BodyDataStream,
    buf: String,
}

pub(super) enum Read {
    Event(String, String),
    Ended,
    Timeout,
}

impl Stream {
    pub(super) async fn read(&mut self, within: Duration) -> Read {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Some(i) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..i + 2).collect();
                let mut event = String::new();
                let mut data = String::new();
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("event: ") {
                        event = v.to_string();
                    } else if let Some(v) = line.strip_prefix("data: ") {
                        data = v.to_string();
                    }
                }
                return Read::Event(event, data);
            }
            match tokio::time::timeout_at(deadline, self.body.next()).await {
                Err(_) => return Read::Timeout,
                Ok(None) | Ok(Some(Err(_))) => return Read::Ended,
                Ok(Some(Ok(b))) => self.buf.push_str(&String::from_utf8_lossy(&b)),
            }
        }
    }

    /// The next StateChange's "changed".
    pub(super) async fn next(&mut self, within: Duration) -> Value {
        match self.read(within).await {
            Read::Event(ev, data) if ev == "state" => {
                let sc: Value = serde_json::from_str(&data).unwrap();
                assert_eq!(sc["@type"], "StateChange");
                sc["changed"].clone()
            }
            Read::Event(ev, data) => panic!("unexpected event {ev}: {data}"),
            Read::Ended => panic!("stream ended"),
            Read::Timeout => panic!("no StateChange"),
        }
    }

    pub(super) async fn none(&mut self, within: Duration) {
        match self.read(within).await {
            Read::Timeout => {}
            Read::Event(ev, data) => panic!("unexpected {ev} {data}"),
            Read::Ended => panic!("stream ended"),
        }
    }
}

pub(super) async fn stream(e: &Env, query: &str) -> Stream {
    let req = http::Request::get(format!("/jmap/eventsource{query}"))
        .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
        .body(Body::empty())
        .unwrap();
    let resp = e.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()["content-type"].to_str().unwrap(),
        "text/event-stream"
    );
    // The server registered the connection before answering.
    assert!(e.srv.stream_count("usr_alice") > 0);
    Stream {
        body: resp.into_body().into_data_stream(),
        buf: String::new(),
    }
}

fn changes(v: Value) -> Changes {
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn test_event_source_debounce_merges_accounts() {
    let e = new_env(DEFAULT_PUSH_DEBOUNCE);
    let mut s = stream(&e, "?types=*&closeafter=no&ping=0").await;
    let bus = e.srv.changes();
    let start = Instant::now();
    bus.publish(
        "usr_alice",
        changes(json!({"a1": {"Email": "s1", "Mailbox": "m1"}})),
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    bus.publish(
        "usr_alice",
        changes(json!({"a1": {"Email": "s2"}, "a2": {"Email": "g1"}})),
    );
    bus.publish("usr_bob", changes(json!({"b1": {"Email": "x"}}))); // another user

    let c = s.next(Duration::from_secs(2)).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(400),
        "sent after {elapsed:?}, before the debounce window"
    );
    assert_eq!(
        c,
        json!({"a1": {"Email": "s2", "Mailbox": "m1"}, "a2": {"Email": "g1"}})
    );
    s.none(Duration::from_millis(700)).await;
}

#[tokio::test]
async fn test_event_source_types_filter() {
    let e = new_env(Duration::from_millis(20));
    let mut s = stream(&e, "?types=Email,Thread&closeafter=no&ping=0").await;
    let bus = e.srv.changes();
    bus.publish("usr_alice", changes(json!({"a1": {"Mailbox": "m1"}})));
    s.none(Duration::from_millis(200)).await;
    bus.publish(
        "usr_alice",
        changes(json!({"a1": {"Mailbox": "m2", "Email": "e1"}})),
    );
    let c = s.next(Duration::from_secs(1)).await;
    assert_eq!(c, json!({"a1": {"Email": "e1"}}));
}

#[tokio::test]
async fn test_event_source_close_after_state() {
    let e = new_env(Duration::from_millis(20));
    let mut s = stream(&e, "?types=*&closeafter=state&ping=0").await;
    e.srv
        .changes()
        .publish("usr_alice", changes(json!({"a1": {"Email": "e1"}})));
    s.next(Duration::from_secs(1)).await;
    assert!(
        matches!(s.read(Duration::from_secs(2)).await, Read::Ended),
        "stream not closed after the state event"
    );
    wait_for(|| e.srv.stream_count("usr_alice") == 0).await;
}

#[tokio::test]
async fn test_event_source_end_user_and_disconnect() {
    let e = new_env(Duration::from_millis(20));
    let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let o = std::sync::Arc::clone(&observed);
    e.srv
        .observe_streams(move |user, n| o.lock().unwrap().push((user.to_string(), n)));
    let mut s = stream(&e, "").await;
    assert_eq!(e.srv.end_user_streams("usr_alice"), 1, "ended streams");
    assert!(
        matches!(s.read(Duration::from_secs(2)).await, Read::Ended),
        "stream still open after end_user_streams"
    );

    // A client that goes away is unsubscribed.
    let s = stream(&e, "").await;
    drop(s);
    wait_for(|| e.srv.stream_count("usr_alice") == 0).await;
    assert_eq!(
        *observed.lock().unwrap(),
        vec![
            ("usr_alice".to_string(), 1),
            ("usr_alice".to_string(), 0),
            ("usr_alice".to_string(), 1),
            ("usr_alice".to_string(), 0),
        ]
    );
}

#[tokio::test]
async fn test_event_source_ping() {
    let e = new_env(Duration::ZERO);
    let mut s = stream(&e, "?types=*&closeafter=no&ping=1").await;
    match s.read(Duration::from_secs(3)).await {
        Read::Event(ev, data) => {
            assert_eq!((ev.as_str(), data.as_str()), ("ping", r#"{"interval":1}"#));
        }
        _ => panic!("no ping"),
    }
    assert_eq!(
        e.get("/jmap/eventsource?ping=-1", "alice").await.status,
        400,
        "bad ping"
    );
    assert_eq!(
        e.get("/jmap/eventsource?closeafter=never", "alice")
            .await
            .status,
        400,
        "bad closeafter"
    );
}

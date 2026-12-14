use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};
use http::StatusCode;
use tower::ServiceExt;

use super::*;
use crate::model::{AuditLog, User};
use crate::service::accounts_session::AdminPrincipal;
use crate::service::errors::Error as ServiceError;

fn ip() -> ClientIpFn {
    Arc::new(|_: &http::request::Parts| "198.51.100.7".to_owned())
}

async fn body_string(resp: Response) -> String {
    String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn request_id_and_trace_id() {
    let app = common(
        Router::new().route(
            "/t",
            get(|req: Request| async move { trace_id(req.extensions()).to_owned() }),
        ),
        ip(),
    );
    let resp = app
        .oneshot(Request::get("/t").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let id = resp.headers()["x-request-id"].to_str().unwrap().to_owned();
    assert_eq!(id.len(), 16);
    assert_eq!(body_string(resp).await, id);
}

#[tokio::test]
async fn recover_answers_500() {
    let app = common(
        Router::new().route(
            "/boom",
            get(|| async {
                if true {
                    panic!("boom");
                }
                ""
            }),
        ),
        ip(),
    );
    let resp = app
        .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 500);
    assert!(resp.headers().contains_key("x-request-id"));
    assert_eq!(
        body_string(resp).await,
        r#"{"code":50000,"data":{},"msg":"internal_error"}"#
    );
}

#[tokio::test]
async fn require_json_rejects_other_types() {
    let app = Router::new()
        .route("/w", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn(require_json));
    let send = |ct: Option<&str>, body: &'static str| {
        let mut b = Request::post("/w");
        if let Some(ct) = ct {
            b = b.header("content-type", ct);
        }
        app.clone().oneshot(b.body(Body::from(body)).unwrap())
    };
    assert_eq!(
        send(Some("application/json"), "{}").await.unwrap().status(),
        200
    );
    assert_eq!(
        send(Some("application/json; charset=utf-8"), "{}")
            .await
            .unwrap()
            .status(),
        200
    );
    let resp = send(Some("text/plain"), "{}").await.unwrap();
    assert_eq!(resp.status(), 415);
    assert_eq!(
        body_string(resp).await,
        r#"{"code":41500,"data":{},"msg":"unsupported_media_type"}"#
    );
    assert_eq!(send(None, "{}").await.unwrap().status(), 415);
    // No body, no type needed.
    assert_eq!(send(None, "").await.unwrap().status(), 200);
}

fn user() -> User {
    User {
        id: 1,
        public_id: "u_public".into(),
        email: "user@example.com".into(),
        name: "User".into(),
        password_hash: String::new(),
        role: "owner".into(),
        disabled: false,
        last_login_at: None,
        created_at: None,
        updated_at: None,
    }
}

fn resolver() -> SessionResolver {
    Arc::new(|token: String| {
        Box::pin(async move {
            match token.as_str() {
                "good" => Ok(AdminPrincipal {
                    user: user(),
                    session_id: 1,
                }),
                "broken" => Err(ServiceError::Internal("db".into())),
                _ => Err(ServiceError::Unauthenticated),
            }
        })
    })
}

#[derive(Default)]
struct Recorder(Mutex<Vec<AuditLog>>);

#[async_trait]
impl AuditRecorder for Recorder {
    async fn record(&self, e: &mut AuditLog) -> Result<(), ServiceError> {
        self.0.lock().unwrap().push(e.clone());
        Ok(())
    }
}

fn admin_app(rec: Arc<Recorder>) -> Router {
    let session = from_fn_with_state(resolver(), require_session);
    let api =
        Router::new()
            .route(
                "/api/admin/me",
                get(|req: Request| async move {
                    principal(req.extensions()).unwrap().user.email.clone()
                })
                .route_layer(session.clone()),
            )
            .route(
                "/api/admin/users",
                post(|body: String| async move {
                    (
                        StatusCode::CREATED,
                        [("content-type", "application/json")],
                        format!(
                            r#"{{"code":200,"data":{{"len":{}}},"msg":"success"}}"#,
                            body.len()
                        ),
                    )
                })
                .route_layer(session),
            )
            .route(
                "/api/admin/login",
                post(|req: Request| async move {
                    set_audit_actor(req.extensions(), &user());
                    resputil::fail_status(401, 40101, "invalid_credentials")
                }),
            );
    common(
        admin_api(
            api,
            AuditState {
                recorder: rec,
                client_ip: ip(),
            },
        ),
        ip(),
    )
}

#[tokio::test]
async fn session_csrf_and_audit() {
    let rec = Arc::new(Recorder::default());
    let app = admin_app(rec.clone());
    let call = |req: Request| app.clone().oneshot(req);

    // No session.
    let resp = call(Request::get("/api/admin/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(
        body_string(resp).await,
        r#"{"code":40100,"data":{},"msg":"unauthenticated"}"#
    );
    let resp = call(
        Request::get("/api/admin/me")
            .header("cookie", "gw_session=broken")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 500);
    let resp = call(
        Request::get("/api/admin/me")
            .header("cookie", "gw_session=good")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(body_string(resp).await, "user@example.com");
    assert!(rec.0.lock().unwrap().is_empty(), "reads are not audited");

    // A write without the CSRF token.
    let resp = call(
        Request::post("/api/admin/users")
            .header("cookie", "gw_session=good")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"email":"user@example.com","password":"secret"}"#,
            ))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 403);
    // With it.
    let resp = call(
        Request::post("/api/admin/users")
            .header("cookie", "gw_session=good; csrf_token=tok")
            .header("x-csrf-token", "tok")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"email":"user@example.com","password":"secret"}"#,
            ))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 201);
    let trace = resp.headers()["x-request-id"].to_str().unwrap().to_owned();
    assert_eq!(
        body_string(resp).await,
        r#"{"code":200,"data":{"len":48},"msg":"success"}"#
    );
    // Sign-in names the actor itself.
    let resp = call(
        Request::post("/api/admin/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"email":"user@example.com","password":"x"}"#))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 401);
    // Unsupported media type is still audited (Audit runs outside RequireJSON).
    let resp = call(
        Request::post("/api/admin/login")
            .header("content-type", "text/plain")
            .body(Body::from("hi"))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 415);

    let logs = rec.0.lock().unwrap().clone();
    assert_eq!(logs.len(), 4);
    let (csrf, created, login, unsupported) = (&logs[0], &logs[1], &logs[2], &logs[3]);
    assert_eq!((csrf.status, csrf.code), (403, 40300));
    assert_eq!(csrf.actor_id.as_deref(), Some("u_public"));
    assert_eq!(created.method, "POST");
    assert_eq!(created.path, "/api/admin/users");
    assert_eq!(
        created.params.as_deref(),
        Some(r#"{"email":"user@example.com","password":"***"}"#)
    );
    assert_eq!((created.status, created.code), (201, 200));
    assert_eq!(created.msg.as_deref(), Some("success"));
    assert_eq!(created.ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(created.trace_id.as_deref(), Some(trace.as_str()));
    assert_eq!(created.actor_email.as_deref(), Some("user@example.com"));
    assert_eq!((login.status, login.code), (401, 40101));
    assert_eq!(login.actor_id.as_deref(), Some("u_public"));
    assert_eq!((unsupported.status, unsupported.code), (415, 41500));
    assert_eq!(unsupported.actor_id.as_deref(), Some(""));
    assert_eq!(
        unsupported.params.as_deref(),
        Some(r#"{"_unparsed_bytes":2}"#)
    );
}

#[tokio::test]
async fn audit_large_body_and_non_json_response() {
    let rec = Arc::new(Recorder::default());
    let app = admin_api(
        Router::new().route(
            "/api/admin/x",
            post(
                |body: Result<String, axum::extract::rejection::StringRejection>| async move {
                    match body {
                        Ok(_) => (StatusCode::OK, "plain"),
                        Err(_) => (StatusCode::BAD_REQUEST, "unreadable"),
                    }
                },
            ),
        ),
        AuditState {
            recorder: rec.clone(),
            client_ip: ip(),
        },
    );
    let big = format!(r#"{{"a":"{}"}}"#, "x".repeat(70 << 10));
    let resp = app
        .oneshot(
            Request::post("/api/admin/x")
                .header("content-type", "application/json")
                .body(Body::from(big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(body_string(resp).await, "unreadable");
    let logs = rec.0.lock().unwrap().clone();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].params.as_deref(), Some(""));
    assert_eq!((logs[0].status, logs[0].code), (400, 40000));
    assert_eq!(logs[0].trace_id.as_deref(), Some(""));
}

#[test]
fn remote_addr_unmaps_ipv4() {
    let mut ext = http::Extensions::new();
    assert_eq!(remote_addr(&ext).to_string(), "0.0.0.0:0");
    ext.insert(ConnectInfo::<SocketAddr>(
        "[::ffff:192.0.2.1]:4321".parse().unwrap(),
    ));
    assert_eq!(remote_addr(&ext).to_string(), "192.0.2.1:4321");
    ext.insert(ConnectInfo::<SocketAddr>(
        "[2001:db8::1]:80".parse().unwrap(),
    ));
    assert_eq!(remote_addr(&ext).to_string(), "[2001:db8::1]:80");
}

/// A handler behind [`run_to_completion`] finishes after its client hung up, sees the
/// request's trace id, and the shutdown wait on the tracker covers it.
#[tokio::test]
async fn run_to_completion_survives_hang_up() {
    let tasks = TaskTracker::new();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let gate = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::new(Mutex::new(None::<String>));
    let (g, s) = (Arc::clone(&gate), Arc::clone(&seen));
    let app = common(
        Router::new()
            .route(
                "/w",
                post(move |req: Request| async move {
                    if let Some(tx) = entered_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    g.notified().await;
                    *s.lock().unwrap() = Some(trace_id(req.extensions()).to_owned());
                    "ok"
                }),
            )
            .layer(from_fn_with_state(tasks.clone(), run_to_completion)),
        ip(),
    );
    let client = tokio::spawn(app.oneshot(Request::post("/w").body(Body::empty()).unwrap()));
    entered_rx.await.unwrap();
    client.abort();
    let _ = client.await;

    tasks.close();
    let wait = tokio::spawn(async move { tasks.wait().await });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!wait.is_finished(), "tracker does not cover the handler");
    gate.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), wait)
        .await
        .expect("handler finishes")
        .unwrap();
    let id = seen
        .lock()
        .unwrap()
        .clone()
        .expect("handler stopped at hang-up");
    assert_eq!(id.len(), 16, "trace id carried into the task");
}

#[tokio::test]
async fn run_to_completion_panic_answers_500() {
    let app = common(
        Router::new()
            .route(
                "/boom",
                get(|| async {
                    if true {
                        panic!("boom");
                    }
                    ""
                }),
            )
            .layer(from_fn_with_state(TaskTracker::new(), run_to_completion)),
        ip(),
    );
    let resp = app
        .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 500);
    assert_eq!(
        body_string(resp).await,
        r#"{"code":50000,"data":{},"msg":"internal_error"}"#
    );
}

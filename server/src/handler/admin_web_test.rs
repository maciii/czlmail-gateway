use std::path::Path;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::any;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION};
use tower::ServiceExt;

use super::*;

fn gateway(web: AdminWeb) -> Router {
    let not_found = || async { ApiError::NOT_FOUND.into_response() };
    mount(
        Router::new().route("/api/admin/{*rest}", any(not_found)),
        web,
    )
    .fallback(not_found)
}

async fn get(app: &Router, method: Method, p: &str) -> (u16, String, String, http::HeaderMap) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(p)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let loc = headers
        .get(LOCATION)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    (
        status,
        String::from_utf8_lossy(&body).into_owned(),
        loc,
        headers,
    )
}

fn write(root: &Path, p: &str, body: &str) {
    let full = root.join(p);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, body).unwrap();
}

#[tokio::test]
async fn admin_web() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "index.html", "overview");
    write(root, "mailboxes/index.html", "mailboxes");
    write(root, "404.html", "missing");
    write(root, "_next/static/app.js", "js");
    let (web, ok) = new_admin_web(root);
    assert!(ok, "web not installed");
    let app = gateway(web);
    let cases = [
        ("/admin/", "overview", "", 200),
        ("/admin/mailboxes/", "mailboxes", "", 200),
        ("/admin", "", "/admin/", 308),
        ("/admin/mailboxes?x=1", "", "/admin/mailboxes/?x=1", 308),
        ("/admin/_next/static/app.js", "js", "", 200),
        ("/admin/nope/", "missing", "", 404),
        ("/setup?token=abc", "", "/admin/setup/?token=abc", 302),
        ("/", "", "/admin/", 302),
    ];
    for (p, body, loc, status) in cases {
        let (st, b, l, _) = get(&app, Method::GET, p).await;
        assert!(
            st == status && (body.is_empty() || b == body) && l == loc,
            "{p}: {st} {b:?} {l:?}"
        );
    }
    // The API never falls through to pages.
    let (st, body, _, _) = get(&app, Method::GET, "/api/admin/nope").await;
    assert!(st == 404 && body.contains("40400"), "api 404: {st} {body}");
    // Only GET redirects; other methods on / get the JSON 404.
    let (st, body, _, _) = get(&app, Method::POST, "/").await;
    assert!(st == 404 && body.contains("40400"), "POST /: {st} {body}");
    let (st, _, _, _) = get(&app, Method::POST, "/admin/").await;
    assert_eq!(st, 405);

    let (missing, ok) = new_admin_web(root.join("absent"));
    assert!(!ok, "absent dir reported installed");
    let resp = missing
        .handle(Request::get("/admin/").body(Body::empty()).unwrap())
        .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// The real Next.js export (`cd web && npm run build`), when it has been built.
#[tokio::test]
async fn admin_web_real_export() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/out");
    if !root.join("index.html").exists() {
        eprintln!("skipped: no web/out (cd web && npm ci && npm run build)");
        return;
    }
    let (web, ok) = new_admin_web(&root);
    assert!(ok);
    let app = gateway(web);

    let (st, body, _, h) = get(&app, Method::GET, "/admin/").await;
    assert_eq!(st, 200);
    assert!(body.contains("/admin/_next/static/"), "basePath assets");
    assert_eq!(h[CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(
        h[CACHE_CONTROL],
        "no-store, no-cache, must-revalidate, max-age=0"
    );

    let (st, _, _, h) = get(&app, Method::HEAD, "/admin/mailboxes/").await;
    assert_eq!(st, 200);
    assert_eq!(h[CONTENT_TYPE], "text/html; charset=utf-8");

    let (st, _, loc, _) = get(&app, Method::GET, "/admin/system").await;
    assert_eq!((st, loc.as_str()), (308, "/admin/system/"));

    // A hashed asset referenced by the overview page.
    let asset = body
        .split('"')
        .find(|s| s.starts_with("/admin/_next/static/") && s.ends_with(".js"))
        .expect("script in index.html")
        .to_owned();
    let (st, _, _, h) = get(&app, Method::GET, &asset).await;
    assert_eq!(st, 200, "{asset}");
    assert_eq!(h[CACHE_CONTROL], "public, max-age=31536000, immutable");

    // RSC payloads, including Next 16's route-group files with `!` in the name, by the
    // dotted path the client router requests. A build on Windows writes those files as
    // nested directories instead of dotted names; there the directory path must work too.
    let mut paths = vec![
        "/admin/index.txt",
        "/admin/__next._tree.txt",
        "/admin/__next.!KGNvbnNvbGUp.__PAGE__.txt",
        "/admin/mailboxes/__next.!KGNvbnNvbGUp.mailboxes.__PAGE__.txt",
        "/admin/login/__next.!KGF1dGgp.login.__PAGE__.txt",
        "/admin/mailboxes/__next.%21KGNvbnNvbGUp.mailboxes.__PAGE__.txt",
    ];
    if root.join("__next.!KGNvbnNvbGUp/__PAGE__.txt").exists() {
        paths.push("/admin/__next.!KGNvbnNvbGUp/__PAGE__.txt");
        paths.push("/admin/mailboxes/__next.!KGNvbnNvbGUp/mailboxes/__PAGE__.txt");
    }
    for p in paths {
        let (st, _, _, h) = get(&app, Method::GET, p).await;
        assert_eq!(st, 200, "{p}");
        assert_eq!(h[CONTENT_TYPE], "text/x-component; charset=utf-8", "{p}");
        assert_eq!(
            h[CACHE_CONTROL],
            "public, max-age=60, stale-while-revalidate=300"
        );
        assert_eq!(
            h["vary"],
            "RSC, Next-Router-State-Tree, Next-Router-Prefetch"
        );
    }

    let (st, _, _, h) = get(&app, Method::GET, "/admin/manifest.webmanifest").await;
    assert_eq!(st, 200);
    assert_eq!(h[CACHE_CONTROL], "public, max-age=300");
    let (st, _, _, h) = get(&app, Method::GET, "/admin/logo.svg").await;
    assert_eq!(st, 200);
    assert_eq!(h[CACHE_CONTROL], "public, max-age=86400");

    // Unknown page: the export's 404 page; unknown asset: plain 404, never HTML.
    let (st, body, _, h) = get(&app, Method::GET, "/admin/nope/").await;
    assert_eq!(st, 404);
    assert!(body.contains("<html"));
    assert_eq!(
        h[CACHE_CONTROL],
        "no-store, no-cache, must-revalidate, max-age=0"
    );
    let (st, body, _, h) = get(&app, Method::GET, "/admin/_next/static/nope.js").await;
    assert_eq!(st, 404);
    assert_eq!(body, "404 page not found\n");
    assert_eq!(h[CACHE_CONTROL], "no-store");
}

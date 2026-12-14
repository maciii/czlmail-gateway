#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use bytes::Bytes;

use super::blob_store::set_times;
use super::helpers_test::*;
use super::*;

#[tokio::test]
async fn test_upload_download() {
    let e = new_env(Duration::ZERO);
    let data: &[u8] = b"hello blob \x00\x01";
    let up = e.upload("a1", data.to_vec()).await;
    let id = up["blobId"].as_str().unwrap().to_string();
    assert!(
        up["accountId"] == "a1" && up["size"] == data.len() && id.starts_with('u'),
        "upload response: {up}"
    );
    assert_eq!(up["type"], "application/octet-stream");
    let r = e.get(&format!("/jmap/download/a1/{id}/x"), "alice").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, data);

    // Download headers: type from the query, attachment with an encoded name.
    let r = e
        .get(
            &format!("/jmap/download/a1/{id}/%E6%8A%A5%E5%91%8A.txt?type=text/plain"),
            "alice",
        )
        .await;
    assert_eq!(r.ctype(), "text/plain", "{:?}", r.headers);
    assert_eq!(
        r.header("content-disposition"),
        "attachment; filename*=utf-8''%E6%8A%A5%E5%91%8A.txt"
    );
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    assert_eq!(r.header("content-security-policy"), "sandbox");
    assert_eq!(r.header("accept-ranges"), "bytes");
    assert!(!r.header("last-modified").is_empty());

    // The blob belongs to alice's a1: another account of hers does not see it.
    let r = e.get(&format!("/jmap/download/a2/{id}/x"), "alice").await;
    assert_eq!(r.status, 404, "other account");
    // Unknown account.
    let r = e.get(&format!("/jmap/download/zz/{id}/x"), "alice").await;
    assert!(
        r.status == 404 && problem_of(&r.body)["code"] == 40420,
        "unknown account: {} {}",
        r.status,
        r.text()
    );
}

#[tokio::test]
async fn test_download_ranges() {
    let e = new_env(Duration::ZERO);
    let up = e.upload("a1", b"0123456789".to_vec()).await;
    let id = up["blobId"].as_str().unwrap();
    let range = |r: &'static str| {
        http::Request::get(format!("/jmap/download/a1/{id}/x?type=text/plain"))
            .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
            .header(http::header::RANGE, r)
            .body(Body::empty())
            .unwrap()
    };
    let r = e.send(range("bytes=2-4")).await;
    assert_eq!(r.status, 206);
    assert_eq!(r.body, b"234");
    assert_eq!(r.header("content-range"), "bytes 2-4/10");
    let r = e.send(range("bytes=-3")).await;
    assert_eq!((r.status, r.body.as_slice()), (206, b"789".as_slice()));
    let r = e.send(range("bytes=20-")).await;
    assert_eq!(r.status, 416);
    assert_eq!(r.header("content-range"), "bytes */10");
    let r = e.send(range("bytes=0-1,8-")).await;
    assert_eq!(r.status, 206);
    let ctype = r.ctype().to_string();
    let boundary = ctype
        .strip_prefix("multipart/byteranges; boundary=")
        .unwrap();
    assert_eq!(
        r.text(),
        format!(
            "--{boundary}\r\nContent-Range: bytes 0-1/10\r\nContent-Type: text/plain\r\n\r\n01\r\n--{boundary}\r\nContent-Range: bytes 8-9/10\r\nContent-Type: text/plain\r\n\r\n89\r\n--{boundary}--\r\n"
        )
    );
    assert_eq!(r.header("content-length"), r.body.len().to_string());
    // A conditional request for an unchanged blob.
    let lm = e
        .get(&format!("/jmap/download/a1/{id}/x"), "alice")
        .await
        .header("last-modified")
        .to_string();
    let req = http::Request::get(format!("/jmap/download/a1/{id}/x"))
        .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
        .header(http::header::IF_MODIFIED_SINCE, lm)
        .body(Body::empty())
        .unwrap();
    assert_eq!(e.send(req).await.status, 304);
}

#[tokio::test]
async fn test_upload_too_large() {
    let e = new_env(Duration::ZERO);
    let chunk = Bytes::from(vec![0u8; 1 << 20]);
    let n = (MAX_SIZE_UPLOAD as usize).div_ceil(1 << 20) + 1;
    let stream =
        futures_util::stream::iter((0..n).map(move |_| Ok::<Bytes, std::io::Error>(chunk.clone())));
    let req = http::Request::post("/jmap/upload/a1/")
        .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
        .body(Body::from_stream(stream))
        .unwrap();
    let r = e.send(req).await;
    assert!(
        r.status == 413 && problem_of(&r.body)["limit"] == "maxSizeUpload",
        "{} {}",
        r.status,
        r.text()
    );
    // A declared length over the limit is refused before reading.
    let req = http::Request::post("/jmap/upload/a1/")
        .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
        .header(
            http::header::CONTENT_LENGTH,
            (MAX_SIZE_UPLOAD + 1).to_string(),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(e.send(req).await.status, 413);
}

struct UnavailableSource;

impl BlobSource for UnavailableSource {
    fn open_blob<'a>(
        &'a self,
        _user_id: &'a str,
        _account_id: &'a str,
        blob_id: &'a str,
    ) -> BoxFuture<'a, Result<Blob, BlobError>> {
        Box::pin(async move {
            if blob_id == "m404" {
                return Err(BlobError::NotFound);
            }
            Err(BlobError::Upstream(UpstreamError {
                status: UPSTREAM_AUTH_REQUIRED.to_string(),
                code: 40110,
            }))
        })
    }
}

struct StaticSource;

impl BlobSource for StaticSource {
    fn open_blob<'a>(
        &'a self,
        _user_id: &'a str,
        _account_id: &'a str,
        _blob_id: &'a str,
    ) -> BoxFuture<'a, Result<Blob, BlobError>> {
        Box::pin(async move {
            Ok(Blob {
                body: BlobBody::Stream(Box::pin(std::io::Cursor::new(b"raw message".to_vec()))),
                size: Some(11),
                mod_time: None,
            })
        })
    }
}

#[tokio::test]
async fn test_download_dispatch_by_prefix() {
    let e = new_env(Duration::ZERO);
    e.srv
        .register_blob_source(b'm', Arc::new(UnavailableSource))
        .unwrap();
    e.srv
        .register_blob_source(b'p', Arc::new(StaticSource))
        .unwrap();
    assert!(
        e.srv
            .register_blob_source(b'u', Arc::new(StaticSource))
            .is_err()
    );

    let r = e.get("/jmap/download/a1/m123/x.eml", "alice").await;
    assert!(
        r.status == 503 && r.ctype() == "application/problem+json",
        "{} {} {}",
        r.status,
        r.ctype(),
        r.text()
    );
    let p = problem_of(&r.body);
    assert!(
        p["code"] == 50320
            && p["czlUpstream"]["status"] == "authRequired"
            && p["czlUpstream"]["code"] == 40110,
        "problem: {p}"
    );
    assert_eq!(e.get("/jmap/download/a1/m404/x", "alice").await.status, 404);
    let r = e.get("/jmap/download/a1/p1.2/x", "alice").await;
    assert!(
        r.status == 200 && r.body == b"raw message",
        "static: {} {}",
        r.status,
        r.text()
    );
    assert_eq!(r.header("content-length"), "11");
    assert_eq!(e.get("/jmap/download/a1/zzz/x", "alice").await.status, 404);
}

#[tokio::test]
async fn test_upload_cleanup() {
    let e = new_env(Duration::ZERO);
    let old = e.upload("a1", "old").await;
    let fresh = e.upload("a1", "fresh").await;
    let old_id = old["blobId"].as_str().unwrap();
    let fresh_id = fresh["blobId"].as_str().unwrap();
    let past = SystemTime::now() - UPLOAD_TTL - Duration::from_secs(60);
    set_times(&e.data_dir.path().join("blobs").join(old_id), past).unwrap();
    let n = e.srv.uploads().cleanup(SystemTime::now()).await.unwrap();
    assert_eq!(n, 1, "cleanup");
    let r = e
        .get(&format!("/jmap/download/a1/{old_id}/x"), "alice")
        .await;
    assert_eq!(r.status, 404, "expired blob");
    let r = e
        .get(&format!("/jmap/download/a1/{fresh_id}/x"), "alice")
        .await;
    assert_eq!(r.status, 200, "fresh blob");
    // Touch restarts the TTL.
    set_times(&e.data_dir.path().join("blobs").join(fresh_id), past).unwrap();
    e.srv.uploads().touch(fresh_id).await.unwrap();
    assert_eq!(e.srv.uploads().cleanup(SystemTime::now()).await.unwrap(), 0);
}

#[test]
fn test_media_type() {
    use super::blob_http::media_type;
    assert_eq!(media_type(""), "application/octet-stream");
    assert_eq!(
        media_type("Text/HTML; Charset=UTF-8"),
        "text/html; charset=UTF-8"
    );
    assert_eq!(media_type("nonsense"), "nonsense");
    assert_eq!(media_type("a/b/c"), "application/octet-stream");
    assert_eq!(
        media_type(r#"text/plain; b="x y"; a=1"#),
        r#"text/plain; a=1; b="x y""#
    );
    assert_eq!(
        media_type("text/plain; name*=utf-8''%E6%8A%A5"),
        "text/plain; name*=utf-8''%E6%8A%A5"
    );
}

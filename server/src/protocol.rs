//! Offline transport-neutral handlers. No listener or production authenticator.
mod admin_reads;
mod admin_directory;
mod admin_tasks;
#[cfg(feature = "legacy-keyring")]
pub(crate) fn owned_response(r:http::Response<serde_json::Value>)->http::Response<Vec<u8>>{
    blob_routes::to_wire(r)
}
#[cfg(feature="legacy-keyring")]
pub(crate) mod admin_accounts;
pub(crate) mod system_read;
mod owned_dispatch;
pub(crate) mod cached_mail;
mod raw_mime;
mod draft_mime;
mod draft_write_mount;
pub use draft_write_mount::DetachedMailWriteMount;
pub use owned_dispatch::{DetachedRoutes,RouteError};
mod admin_settings;
mod admission;
pub use admin_reads::{AdminSession, AdminSessionPort};
mod api;
pub(crate) mod application;
pub use admission::{AdmissionClock, BasicLimiter, ProcessClock, Reservation, TrustedPeer};
pub use application::Application;
mod basic;
pub use basic::{Admission, BasicAdmission, BasicAuthenticator, VerificationOutcome};
mod app_password;
mod hash_budget;
pub use app_password::{AppPasswordError, AppPasswords, VerifiedApp};
pub use hash_budget::{HashBudget, MAX_HASH_SLOTS};
mod catalog;
pub mod blob_routes;
pub mod events;
mod registry;
pub(crate) fn legacy_time(raw: &str) -> Option<String> {
    registry::canonical(Some(raw))
}
pub use catalog::{Authenticator, Identity, MethodContext, ReadGateway};
pub use registry::{RunnerLease, Status};
mod email_query;
pub mod identity_set;
pub use identity_set::DetachedIdentityMount;
pub mod batch_email;
pub mod batch_index;
mod batch_mount;
pub use batch_mount::DetachedBatchEmailMount;
pub mod email_import;
mod import_mount;
pub use import_mount::DetachedImportMount;
pub mod keyword_update;
pub mod keyword_writer;
pub mod keyword_index;
mod keyword_mount;
pub use keyword_mount::DetachedKeywordMount;
mod mailbox;
pub mod mailbox_index;
mod mailbox_mount;
pub mod mailbox_set;
pub use mailbox_mount::DetachedMailboxMount;
mod mailbox_query;
mod metadata;
mod plain_body;
pub use plain_body::PlainSections;
mod references;
mod session;
pub mod session_auth;
mod thread;
mod submission_reads;
pub mod submission_set;
pub(crate) mod submission_plans;
mod submission_mount;
pub use submission_mount::DetachedSubmissionMount;

use crate::mailindex::{Error, Index};
use http::{Method, Request, Response, StatusCode, header};
use serde_json::{Value, json};
use std::path::Path;

const ACCOUNT: &str = "test_A-1";
const ORIGIN: &str = "https://example.invalid";
const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const MAX_BODY: usize = 10_000_000;
const MAX_CALLS: usize = 16;

/// A decision supplied by the fixture, never read from a request header.
pub enum Scenario {
    Rejected,
    Throttled(u32),
    Empty,
    Mailbox,
}

pub struct Fixture {
    index: Option<Index>,
    view: session::View,
    scenario: Scenario,
}

impl Fixture {
    /// This fixture is for disposable synthetic data roots only.
    pub fn new(root: &Path, scenario: Scenario) -> Result<Self, Error> {
        let index = if matches!(scenario, Scenario::Mailbox) {
            Some(Index::open(root, ACCOUNT)?)
        } else {
            None
        };
        let view = session::View::new(index.is_some());
        Ok(Self {
            index,
            view,
            scenario,
        })
    }

    /// None means this route is outside the compatibility harness.
    pub fn route(&mut self, req: Request<Vec<u8>>) -> Option<Response<Value>> {
        let session = match (req.method(), req.uri().path()) {
            (&Method::GET, "/jmap/session") => true,
            (&Method::POST, "/jmap/api") => false,
            _ => return None,
        };
        match self.scenario {
            Scenario::Rejected => {
                let mut res = problem(
                    StatusCode::UNAUTHORIZED,
                    "about:blank",
                    40100,
                    "unauthenticated",
                    "Valid credentials are required.",
                );
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static(
                        r#"Basic realm="czlmail gateway", charset="UTF-8""#,
                    ),
                );
                Some(res)
            }
            Scenario::Throttled(seconds) => {
                let mut res = problem(
                    StatusCode::TOO_MANY_REQUESTS,
                    "about:blank",
                    42900,
                    "too_many_requests",
                    "Too many failed sign-in attempts; retry later.",
                );
                res.headers_mut()
                    .insert(header::RETRY_AFTER, seconds.into());
                Some(res)
            }
            Scenario::Empty if session => {
                let mut res = problem(
                    StatusCode::FORBIDDEN,
                    "https://czl.net/jmap/gateway/no-upstream",
                    40301,
                    "no_upstream",
                    "No mailbox is connected to this gateway user yet.",
                );
                res.body_mut()["adminUrl"] = json!(format!("{ORIGIN}/admin/"));
                Some(res)
            }
            _ if session => Some(success(json!(self.view))),
            _ => Some(api::dispatch(
                req.body(),
                false,
                None,
                |_, _| {},
                owned_dispatch::Routing::None,
                |_| false,
                None,
                || {
                    Ok((
                        self.view.clone(),
                        catalog::Scope::Single(self.index.as_mut()),
                    ))
                },
            )),
        }
    }
}

fn success(body: Value) -> Response<Value> {
    let mut res = Response::new(body);
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    res
}

fn problem(status: StatusCode, kind: &str, code: u32, msg: &str, detail: &str) -> Response<Value> {
    let mut res = Response::new(
        json!({"type":kind,"status":status.as_u16(),"code":code,"msg":msg,"detail":detail}),
    );
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/problem+json"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    res
}

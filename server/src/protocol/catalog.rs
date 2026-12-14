//! Transport-neutral read application. The same instance owns the main DB
//! and upstream lifecycle; only a verified identity comes from outside.
use super::{
    ACCOUNT, AppPasswords, HashBudget, MAIL, VerifiedApp, api, problem,
    session::{Account, Capability, View},
    success,
};
use crate::mailindex::{Error, Index};
use http::{Method, Request, Response, StatusCode, header};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
const UPSTREAM: &str = "https://czl.net/jmap/upstream";

use super::registry::{Availability, Registry, RunnerLease, Status, Stopped, canonical};

pub enum Identity {
    Rejected,
    Throttled(u32),
    Verified(String),
    VerifiedApp(VerifiedApp),
}

/// Implemented by a trusted authentication adapter, not by an HTTP client.
pub trait Authenticator {
    fn authenticate(&self, request: &Request<Vec<u8>>, passwords: AppPasswords<'_>) -> Identity;
}

/// Trusted context for a registered, successfully resolved JMAP invocation.
pub struct MethodContext<'a> {
    pub user_public_id: &'a str,
    pub app_password_public_id: Option<&'a str>,
    pub method: &'a str,
    pub call_id: &'a str,
}

pub struct ReadGateway<A> {
    root: PathBuf,
    pub(super) base: String,
    pub(super) info: Option<super::application::GatewayInfo>,
    pub(super) db: Connection,
    pub(super) plain: Option<super::PlainSections>,
    pub(super) submission_reads: bool,
    auth: A,
    admin: Option<Box<dyn super::AdminSessionPort>>,
    pub(super) maintenance: Option<std::sync::Arc<crate::maintenance::DetachedMaintenance>>,
    hash_budget: HashBudget,
    registry: RefCell<Registry>,
}
pub(super) enum Scope<'a> {
    Single(Option<&'a mut Index>),
    Catalog {
        root: &'a Path,
        accounts: BTreeMap<String, Availability>,
        opened: BTreeMap<String, Index>,
    },
}
fn unavailable(status: &str, code: i64) -> Value {
    json!({"type":"serverUnavailable","czlUpstream":{"status":status,"code":code}})
}
impl Scope<'_> {
    pub(super) fn has_account(&self, id: &str) -> bool {
        match self {
            Self::Single(index) => id == ACCOUNT && index.is_some(),
            Self::Catalog { accounts, .. } => accounts.contains_key(id),
        }
    }

    pub(super) fn lookup(&mut self, account: &Value) -> Result<&mut Index, Value> {
        let denied = || Error::InvalidAccount.method_error();
        let id = account.as_str().ok_or_else(denied)?;
        let Self::Catalog {
            root,
            accounts,
            opened,
        } = self
        else {
            return match self {
                Self::Single(Some(index)) if id == ACCOUNT => Ok(index),
                _ => Err(denied()),
            };
        };
        let (known, availability) = accounts.get_key_value(id).ok_or_else(denied)?;
        if let Availability::Stopped(reason) = availability {
            // Go Lookup reports syncing only for a running, not-ready index.
            return Err(match reason {
                Stopped::Paused => unavailable("paused", 42310),
                Stopped::AuthRequired => unavailable("authRequired", 40110),
                Stopped::Unreachable => unavailable("unreachable", 50210),
            });
        }
        use std::collections::btree_map::Entry;
        match opened.entry(known.clone()) {
            Entry::Occupied(slot) => Ok(slot.into_mut()),
            Entry::Vacant(slot) => {
                let index =
                    Index::open(root, known).map_err(|_| unavailable("unreachable", 50210))?;
                if !index.ready().map_err(|e| e.method_error())? {
                    return Err(Error::NotReady.method_error());
                }
                Ok(slot.insert(index))
            }
        }
    }
}
pub(super) fn internal() -> Response<Value> {
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "about:blank",
        50000,
        "internal_error",
        "Internal server error.",
    )
}
impl<A: Authenticator> ReadGateway<A> {
    /// Both arguments come from trusted app configuration, not a request.
    pub fn open(root: &Path, base: &str, auth: A) -> Result<Self, Error> {
        Self::open_with_hash_budget(root, base, auth, HashBudget::default())
    }

    /// Optionally share a smaller quota across gateways in one process.
    /// All instances still acquire from the common process ceiling.
    pub fn open_with_hash_budget(
        root: &Path,
        base: &str,
        auth: A,
        hash_budget: HashBudget,
    ) -> Result<Self, Error> {
        let base = crate::startup::origin(base)
            .map_err(|_| Error::Storage(rusqlite::Error::InvalidQuery))?;
        let db = Connection::open_with_flags(
            root.join("gateway.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "query_only", true)?;
        db.pragma_update(None, "trusted_schema", false)?;
        Ok(Self {
            root: root.into(),
            base,
            info: None,
            plain: None,
            submission_reads: false,
            db,
            auth,
            admin: None,
            maintenance: None,
            hash_budget,
            registry: RefCell::default(),
        })
    }

    /// Explicitly supply a trusted admin session adapter. Basic credentials
    /// are never used as a fallback, and the read port mounts no writes.
    pub fn install_admin_reads(&mut self, port: impl super::AdminSessionPort + 'static) {
        self.admin = Some(Box::new(port));
    }

    /// Admit a runner only after the preceding runner has completed.
    /// Authenticated client routes cannot issue or use a lease.
    pub fn admit_runner(&mut self, id: &str, status: Status) -> Result<RunnerLease, Error> {
        if !Index::valid_id(id) {
            return Err(Error::InvalidAccount);
        }
        let paused = self
            .db
            .query_row(
                "SELECT paused FROM upstreams WHERE public_id=?",
                [id],
                |r| r.get::<_, bool>(0),
            )
            .optional()?;
        match paused {
            None => Err(Error::InvalidAccount),
            Some(true) => {
                self.registry.get_mut().retire(id);
                Err(Error::UpstreamPaused)
            }
            Some(false) => self.registry.get_mut().start(id, status),
        }
    }

    pub fn update_runner(&mut self, lease: &RunnerLease, status: Status) -> Result<bool, Error> {
        self.registry.get_mut().update(lease, status)
    }

    /// Call after the runner has joined; an old completion is a no-op.
    pub fn finish_runner(&mut self, lease: &RunnerLease) -> bool {
        self.registry.get_mut().complete(lease)
    }

    /// Call from the application on a committed pause or deletion, before an
    /// unpause may proceed. Retirement immediately hides reads and discards
    /// callbacks, but holds the slot until the old runner has joined.
    pub fn retire_runner(&mut self, id: &str) {
        self.registry.get_mut().retire(id);
    }

    fn load(&self, user: &str) -> Result<(View, Scope<'_>), ()> {
        let tx = self.db.unchecked_transaction().map_err(|_| ())?;
        let row: Option<(i64, String)> = tx
            .query_row(
                "SELECT id,email FROM users WHERE public_id=? AND disabled=0",
                [user],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| ())?;
        let mut accounts = BTreeMap::new();
        let mut statuses = BTreeMap::new();
        let mut primary = json!({});
        let mut username = String::new();
        if let Some((uid, email)) = row {
            username = email;
            let mut query=tx.prepare("SELECT public_id,name,kind,is_default,paused,status,status_code,status_since FROM upstreams WHERE user_id=? ORDER BY id").map_err(|_|())?;
            let rows = query
                .query_map([uid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                })
                .map_err(|_| ())?;
            for row in rows {
                let (id, name, kind, default, paused, state, stored_code, since) =
                    row.map_err(|_| ())?;
                if !Index::valid_id(&id) {
                    return Err(());
                }
                let saved = Status {
                    state,
                    since_utc: canonical(since.as_deref()).ok_or(())?,
                    code: stored_code.unwrap_or_default(),
                    progress: None,
                };
                // Also retire paused rows discovered while reading an old-store
                // snapshot. Real admin writes must send the explicit commit hook
                // even if a pause/unpause occurs between client requests.
                let mut registry = self.registry.try_borrow_mut().map_err(|_| ())?;
                if paused {
                    registry.retire(&id);
                }
                let (mut st, availability) = registry.project(&id, saved, paused);
                if st.state.is_empty() {
                    st.state = "syncing".into();
                }
                let code = match st.state.as_str() {
                    "paused" => Some(42310),
                    "syncing" => Some(50310),
                    "authRequired" => Some(40110),
                    "unreachable" => Some(if st.code == 0 { 50210 } else { st.code }),
                    _ => None,
                };
                let reauth_url = (st.state == "authRequired")
                    .then(|| format!("{}/admin/upstreams/{id}", self.base));
                let initial_sync = (st.state == "syncing").then(|| {
                    let (done, total) = st.progress.unwrap_or_default();
                    json!({"done":done,"total":total})
                });
                let mail = json!({"maxMailboxesPerEmail":(kind!="gmail").then_some(1),
                    "maxMailboxDepth":null,"maxSizeMailboxName":490,
                    "maxSizeAttachmentsPerEmail":50_000_000,
                    "emailQuerySortOptions":["receivedAt","sentAt","size","subject","from","to","hasKeyword","allInThreadHaveKeyword","someInThreadHaveKeyword"],
                    "mayCreateTopLevelMailbox":true});
                let caps = BTreeMap::from([
                    (MAIL.into(), Capability::Json(mail)),
                    (
                        SUBMISSION.into(),
                        Capability::Json(json!({"maxDelayedSend":0,"submissionExtensions":{}})),
                    ),
                    (
                        UPSTREAM.into(),
                        Capability::Upstream {
                            kind,
                            status: st.state.clone(),
                            status_since: st.since_utc.clone(),
                            code,
                            reauth_url,
                            initial_sync,
                        },
                    ),
                ]);
                if default {
                    primary = json!({(MAIL):id,(SUBMISSION):id});
                }
                accounts.insert(
                    id.clone(),
                    Account {
                        name,
                        is_personal: true,
                        is_read_only: false,
                        account_capabilities: caps,
                    },
                );
                statuses.insert(id, availability);
            }
        }
        tx.commit().map_err(|_| ())?;
        Ok((
            View::build(&self.base, username, accounts, primary, self.info.as_ref(), self.submission_reads),
            Scope::Catalog {
                root: &self.root,
                accounts: statuses,
                opened: BTreeMap::new(),
            },
        ))
    }

    pub fn route(&self, req: Request<Vec<u8>>) -> Option<Response<Value>> {
        self.route_with_method_context(req, |_| {})
    }

    /// Allows trusted internal method ports to receive caller metadata.
    /// IDs are never added to wire responses.
    pub(super) fn repair_detached_keywords(
        &self,
        mount: &dyn super::keyword_mount::DetachedMutationMount,
    ) -> Result<bool, super::keyword_update::KeywordWorkerError> {
        use super::keyword_update::KeywordWorkerError as WriteError;
        if !self.active_keyword_lease(mount) {
            return Err(WriteError::Unavailable);
        }
        let (_, mut scope) = self.load(mount.user()).map_err(|_| WriteError::Unavailable)?;
        scope.lookup(&Value::String(mount.account().into())).map_err(|_| WriteError::Unavailable)?;
        mount.repair()
    }

    fn active_keyword_lease(&self, mount: &dyn super::keyword_mount::DetachedMutationMount) -> bool {
        self.registry.try_borrow().is_ok_and(|r| r.owns_active(mount.account(), mount.lease()))
    }

    pub fn route_with_method_context(
        &self,
        req: Request<Vec<u8>>,
        port: impl FnMut(MethodContext<'_>),
    ) -> Option<Response<Value>> {
        self.route_inner(req, super::owned_dispatch::Routing::None, port)
    }

    pub(super) fn route_with_detached_keywords(
        &self,
        req: Request<Vec<u8>>,
        mount: super::owned_dispatch::Routing<'_>,
    ) -> Option<Response<Value>> {
        self.route_inner(req, mount, |_| {})
    }

    fn verified_user(&self, req: &Request<Vec<u8>>)
        -> Result<(String, Option<String>), Response<Value>> {
        let result = match self
            .auth
            .authenticate(req, AppPasswords::new(&self.db, &self.hash_budget))
        {
            Identity::VerifiedApp(credential) if !credential.user_public_id().is_empty() => (
                credential.user_public_id().to_owned(),
                Some(credential.app_password_public_id().to_owned()),
            ),
            Identity::Verified(id) if !id.is_empty() => (id, None),
            Identity::Throttled(seconds) => {
                let mut res = problem(
                    StatusCode::TOO_MANY_REQUESTS,
                    "about:blank",
                    42900,
                    "too_many_requests",
                    "Too many failed sign-in attempts; retry later.",
                );
                res.headers_mut()
                    .insert(header::RETRY_AFTER, seconds.into());
                return Err(res);
            }
            _ => {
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
                return Err(res);
            }
        };
        Ok(result)
    }


    pub(super) fn route_detached_system(&self,req:&Request<Vec<u8>>,view:super::system_read::SystemSnapshot<'_>)
        ->Option<Response<Value>>{
        let port=self.admin.as_deref()?;
        Some(super::system_read::serve(&self.db,port,req,view))
    }

    pub(super) fn route_detached_task_run(
        &self,req:&Request<Vec<u8>>,now:chrono::DateTime<chrono::Utc>,
        finish:impl FnOnce()->chrono::DateTime<chrono::Utc>,
    )->Option<Response<Value>>{
        let task=super::admin_tasks::target(req)?;
        let port=self.admin.as_deref()?;
        let scheduler=self.maintenance.as_deref()?;
        Some(super::admin_tasks::run(&self.db,port,scheduler,req,task,now,finish))
    }

    pub(super) fn authorize_detached_blob(
        &self, req: &Request<Vec<u8>>, account: &str,
    ) -> Result<String, Response<Value>> {
        let (user, _) = self.verified_user(req)?;
        let (_, scope) = self.load(&user).map_err(|_| internal())?;
        if !scope.has_account(account) {
            return Err(problem(StatusCode::NOT_FOUND,"about:blank",40420,
                "account_not_found","The account does not exist."));
        }
        Ok(user)
    }

    pub(super) fn event_scope(&self, req: &Request<Vec<u8>>)
        -> Result<(String,Option<String>,std::collections::BTreeSet<String>),Response<Value>> {
        let (user, credential) = self.verified_user(req)?;
        let (view, _) = self.load(&user).map_err(|_| internal())?;
        Ok((user, credential, view.accounts.into_keys().collect()))
    }

    pub(super) fn event_owner(&self, account: &str, lease: &RunnerLease)
        -> Result<String, super::events::EventsUnavailable> {
        use super::events::EventsUnavailable;
        if !self.registry.try_borrow().is_ok_and(|r| r.owns_active(account, lease)) {
            return Err(EventsUnavailable);
        }
        self.db.query_row(
            "SELECT u.public_id FROM upstreams a JOIN users u ON u.id=a.user_id
             WHERE a.public_id=? AND a.paused=0 AND u.disabled=0",
            [account], |r| r.get(0),
        ).map_err(|_| EventsUnavailable)
    }

    fn route_inner(
        &self,
        req: Request<Vec<u8>>,
        mount: super::owned_dispatch::Routing<'_>,
        mut port: impl FnMut(MethodContext<'_>),
    ) -> Option<Response<Value>> {
        if let Some(port) = self.admin.as_deref() {
            if let Some(response) = super::admin_reads::route(&self.db, port, &req, self.maintenance.as_deref(), &self.registry) {
                return Some(response);
            }
        }
        let session = match (req.method(), req.uri().path()) {
            (&Method::GET, "/jmap/session") => true,
            (&Method::POST, "/jmap/api") => false,
            _ => return None,
        };
        let (user, credential_id) = match self.verified_user(&req) {
            Ok(ids) => ids,
            Err(res) => return Some(res),
        };
        if !session {
            return Some(api::dispatch(
                req.body(),
                self.info.is_some(),
                self.plain.as_ref(),
                |method, call_id| {
                    port(MethodContext {
                        user_public_id: &user,
                        app_password_public_id: credential_id.as_deref(),
                        method,
                        call_id,
                    })
                },
                mount,
                |m|m.user()==user.as_str() && self.active_keyword_lease(m),
                self.submission_reads.then_some(&self.db),
                || self.load(&user),
            ));
        }
        let Ok((view, _)) = self.load(&user) else {
            return Some(internal());
        };
        if view.accounts.is_empty() {
            let mut res = problem(
                StatusCode::FORBIDDEN,
                "https://czl.net/jmap/gateway/no-upstream",
                40301,
                "no_upstream",
                "No mailbox is connected to this gateway user yet.",
            );
            res.body_mut()["adminUrl"] = json!(format!("{}/admin/", self.base));
            return Some(res);
        }
        Some(success(json!(view)))
    }
}

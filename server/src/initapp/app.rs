use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::Utc;
use serde_json::json;
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::auth::Auth;
use super::http::{self, GO_TIMEOUTS};
use super::newmail::new_mail_notifier;
use super::{Error, install_crypto_provider};
use crate::config::Config;
use crate::cron::{Scheduler, Task, TaskError, prune_task};
use crate::handler::admin::{Admin, UpstreamAccess};
use crate::handler::admin_errors::ApiError;
use crate::handler::admin_web::{self, ADMIN_WEB_PREFIX};
use crate::handler::health::{self, Health};
use crate::handler::wellknown::{self, CzlmailConfig};
use crate::handler::{admin_overview, admin_upstreams};
use crate::middleware::{self, ClientIpFn};
use crate::pkg::jmapserver::{
    self, GATEWAY_CAPABILITY, GatewayInfo, MAIL_CAPABILITY, PushOptions, Server,
};
use crate::router;
use crate::service::invalidation::UserInvalidation;
use crate::service::jmap_accounts::{SUBMISSION_CAPABILITY, UpstreamAccounts};
use crate::service::mail::{self, Cache, DEFAULT_CACHE_BYTES};
use crate::service::masterkey::load_keyring;
use crate::service::metrics::{FLUSH_EVERY, Recorder};
use crate::service::oauth_flow::OAuth;
use crate::service::overview::{OAuthSecretSource, Overview, UpstreamSource};
use crate::service::push_store::PushStore;
use crate::service::settings::SETTING_ALLOW_PRIVATE_NETWORKS;
use crate::service::submission;
use crate::service::system::{System, SystemOptions};
use crate::service::upstream::Timing;
use crate::service::upstream_manager::UpstreamManager;
use crate::service::upstreams::Upstreams;

/// How often expired sessions, audit rows, uploads and the like are pruned.
const CLEANUP_EVERY: Duration = Duration::from_secs(6 * 3600);

/// How long dropping a revoked credential's push subscriptions may take.
const DROP_PUSH_TIMEOUT: Duration = Duration::from_secs(30);

/// The assembled gateway behind its HTTP router. [`super::serve`] and the tests build
/// it the same way, so tests exercise the real routes and wiring.
pub struct App {
    /// Every route with the common middleware; serve it with [`App::serve`].
    pub router: Router,
    pub auth: Auth,
    pub jmap: Arc<Server>,
    pub mail: Arc<mail::Service>,
    /// Manages users' upstream mailboxes; `manager` runs them.
    pub upstreams: Arc<Upstreams>,
    pub manager: Arc<UpstreamManager>,
    /// Counts upstream requests, rate-limit hits and push latency for the overview
    /// trend; the upstream packages record through it.
    pub metrics: Arc<Recorder>,
    pub overview: Arc<Overview>,
    pub tasks: Arc<Scheduler>,
    /// Sends mail (EmailSubmission, Identity).
    pub submission: Arc<submission::Service>,
    /// Adds Gmail / Microsoft upstreams and keeps their tokens.
    pub oauth: Arc<OAuth>,
    pub system: Arc<System>,
    stop: CancellationToken,
    /// Work started by user invalidations.
    bg: TaskTracker,
    /// Admin API requests, which run to the end even when the client hangs up.
    requests: TaskTracker,
}

/// Tunes an [`App`] for tests; the default is production.
#[derive(Default)]
pub struct Options {
    pub submission: submission::Options,
    /// Replaces the overview's upstream cards (tests).
    pub overview_upstreams: Option<Arc<dyn UpstreamSource>>,
    /// The overview's OAuth secret expiry source.
    pub overview_secrets: Option<Arc<dyn OAuthSecretSource>>,
}

/// Loads the keyring, wires the services and starts the background jobs and
/// upstreams. `db` must be open; [`App::close`] stops everything again.
pub async fn new_app(cfg: &Config, db: SqlitePool, version: &str) -> Result<App, Error> {
    new_app_with(cfg, db, version, Options::default()).await
}

/// [`new_app`] with test options.
pub async fn new_app_with(
    cfg: &Config,
    db: SqlitePool,
    version: &str,
    opts: Options,
) -> Result<App, Error> {
    install_crypto_provider();
    let ring = Arc::new(load_keyring(&db, &cfg.master_key).await?);
    let client_ip = middleware::client_ip_fn(Arc::new(cfg.clone()));
    let auth = Auth::new(&db, &ring, Arc::clone(&client_ip)).await?;
    let settings = &auth.settings;
    let data_dir = Path::new(&cfg.data_dir);
    let admin_url = format!("{}{ADMIN_WEB_PREFIX}/", cfg.base_url);

    let mgr = UpstreamManager::new(
        db.clone(),
        Arc::clone(&ring),
        Arc::clone(settings),
        data_dir,
        Timing::default(),
    );
    let gateway = GatewayInfo {
        version: version.to_owned(),
        protocol_version: 1,
        admin_url: admin_url.clone(),
    };
    let jmap = Server::new(jmapserver::Options {
        base_url: cfg.base_url.clone(),
        data_dir: data_dir.to_owned(),
        auth: Arc::clone(&auth.basic) as _,
        accounts: Arc::new(UpstreamAccounts::new(
            db.clone(),
            Arc::clone(&mgr),
            &admin_url,
        )),
        trace_id: Some(Arc::new(|ext| middleware::trace_id(ext).to_owned())),
        push_debounce: Duration::ZERO,
    })?;
    jmap.register_capability(GATEWAY_CAPABILITY, &gateway)?;
    // Server-level values are empty objects (RFC 8621 §1.3); the limits are per
    // account.
    jmap.register_capability(MAIL_CAPABILITY, &json!({}))?;
    jmap.register_capability(SUBMISSION_CAPABILITY, &json!({}))?;
    let push_store = Arc::new(PushStore::new(db.clone(), Arc::clone(&ring)));
    let private = Arc::clone(settings);
    jmap.enable_push(PushOptions {
        allow_private_networks: Some(Arc::new(move || {
            private.bool(SETTING_ALLOW_PRIVATE_NETWORKS)
        })),
        ..PushOptions::new(Arc::clone(&push_store) as _)
    })
    .await?;

    let cache = Arc::new(
        Cache::new(mail::default_cache_dir(data_dir), DEFAULT_CACHE_BYTES)
            .await
            .map_err(Error::MailCache)?,
    );
    let mail_svc = mail::Service::new(mail::Options {
        upstreams: Arc::clone(&mgr) as _,
        uploads: Some(Arc::clone(jmap.uploads())),
        cache: Some(Arc::clone(&cache)),
        on_new_mail: Some(new_mail_notifier(&jmap)),
    })
    .await
    .map_err(Error::MailCache)?;
    mail_svc.register(&jmap)?;
    // Weak: the manager outlives nothing the mail service holds, but the mail service
    // holds the manager.
    let deliver = Arc::downgrade(&mail_svc);
    mgr.on_delivered(Arc::new(move |user, account, idx, ids| {
        if let Some(m) = deliver.upgrade() {
            m.delivered(user, account, Arc::clone(idx), ids);
        }
    }));
    let dropped = Arc::clone(&cache);
    mgr.on_remove(Arc::new(move |account| {
        let cache = Arc::clone(&dropped);
        Box::pin(async move { cache.drop_account(&account).await })
    }));

    let bg = TaskTracker::new();
    subscribe_invalidations(&auth, &jmap, &mgr, &bg);
    // Push connections steer polling: a client connecting syncs everything now, none
    // for 30 minutes slows polling down.
    let observer = Arc::downgrade(&mgr);
    jmap.observe_streams(move |user, n| {
        if let Some(m) = observer.upgrade() {
            m.set_clients(user, n);
        }
    });

    let upstreams = Upstreams::new(
        db.clone(),
        Arc::clone(&ring),
        Arc::clone(settings),
        Arc::clone(&mgr),
    );
    let sending = submission::Service::new(db.clone(), Arc::clone(&mgr) as _, opts.submission);
    sending.register(&jmap);
    let oauth = Arc::new(OAuth::new(
        db.clone(),
        Arc::clone(&ring),
        Arc::clone(&upstreams) as _,
        Arc::clone(&mgr) as _,
        &cfg.base_url,
    ));
    upstreams.set_oauth(&oauth);
    mgr.set_oauth(&oauth);

    let rec = Arc::new(Recorder::new(db.clone()));
    let tasks = Arc::new(tasks(&auth, &jmap, &rec, &push_store, &mgr, &sending));
    mgr.set_metrics(Arc::clone(&rec));
    let stop = CancellationToken::new();
    if let Err(e) = mgr.run(Arc::clone(&jmap) as _).await {
        stop.cancel();
        return Err(e.into());
    }
    tasks.start(stop.clone());

    let (web, web_installed) = admin_web::new_admin_web(&cfg.web_dir);
    if !web_installed {
        tracing::warn!(web_dir = %cfg.web_dir, "admin web not found; /admin/ answers 503");
    }
    let streams = Arc::downgrade(&jmap);
    let system = Arc::new(System::new(
        db.clone(),
        SystemOptions {
            data_dir: data_dir.to_owned(),
            base_url: cfg.base_url.clone(),
            version: version.to_owned(),
            env: cfg.public_env(),
            streams: Some(Arc::new(move |user| {
                streams.upgrade().map_or(0, |j| j.stream_count(user))
            })),
            admin_web: web_installed,
        },
    ));
    let overview = Arc::new(Overview {
        upstreams: Some(
            opts.overview_upstreams
                .unwrap_or_else(|| Arc::clone(&upstreams) as _),
        ),
        secrets: opts.overview_secrets,
        metrics: Arc::clone(&rec),
        system: Some(Arc::clone(&system)),
        now: None,
    });
    let admin = Arc::new(Admin {
        accounts: Arc::clone(&auth.accounts),
        settings: Arc::clone(settings),
        audit: Arc::clone(&auth.audit),
        system: Arc::clone(&system),
        tasks: Arc::clone(&tasks),
        upstreams: Some(Arc::clone(&upstreams) as Arc<dyn UpstreamAccess>),
        submission: Some(Arc::clone(&sending)),
        oauth: Some(Arc::clone(&oauth)),
        client_ip: Arc::clone(&client_ip),
        secure_cookies: cfg.secure_cookies(),
    });

    let requests = TaskTracker::new();
    let router = new_router(Routes {
        client_ip,
        health: Health {
            db,
            version: version.to_owned(),
        },
        admin: Some(AdminRoutes {
            admin,
            upstreams: Arc::clone(&upstreams),
            overview: Arc::clone(&overview),
            requests: requests.clone(),
        }),
        jmap: Some(Arc::clone(&jmap)),
        czlmail: Some(CzlmailConfig { gateway }),
        web: Some(web),
    });
    Ok(App {
        router,
        auth,
        jmap,
        mail: mail_svc,
        upstreams,
        manager: mgr,
        metrics: rec,
        overview,
        tasks,
        submission: sending,
        oauth,
        system,
        stop,
        bg,
        requests,
    })
}

/// A disabled user or revoked app password drops the user's push streams (clients
/// with a still-valid app password reconnect at once) and the push subscriptions of
/// the revoked credentials, so a revoked device stops getting mail summaries. A
/// deleted user's upstreams stop and their index files go.
fn subscribe_invalidations(
    auth: &Auth,
    jmap: &Arc<Server>,
    mgr: &Arc<UpstreamManager>,
    bg: &TaskTracker,
) {
    let jmap: Weak<Server> = Arc::downgrade(jmap);
    let mgr: Weak<UpstreamManager> = Arc::downgrade(mgr);
    let bg = bg.clone();
    auth.invalidations.subscribe(move |ev: &UserInvalidation| {
        let Some(j) = jmap.upgrade() else {
            return;
        };
        j.end_user_streams(&ev.user_public_id);
        if ev.reason == "deleted"
            && let Some(m) = mgr.upgrade()
        {
            let user = ev.user_public_id.clone();
            bg.spawn(async move { m.remove_user(&user).await });
        }
        if ev.reason == "email_changed" {
            return; // same credentials, same mailboxes
        }
        let (user, cred) = (ev.user_public_id.clone(), ev.app_password_id.clone());
        bg.spawn(async move {
            let res =
                tokio::time::timeout(DROP_PUSH_TIMEOUT, j.drop_push_subscriptions(&user, &cred))
                    .await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(user = %user, err = %e, "drop push subscriptions");
                }
                Err(_) => {
                    tracing::error!(user = %user, err = "timeout", "drop push subscriptions");
                }
            }
        });
    });
}

fn count(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The background jobs; they show in the admin's task center.
fn tasks(
    auth: &Auth,
    jmap: &Arc<Server>,
    rec: &Arc<Recorder>,
    push_store: &Arc<PushStore>,
    mgr: &Arc<UpstreamManager>,
    sending: &Arc<submission::Service>,
) -> Scheduler {
    let mut tasks = Scheduler::new();
    let accounts = Arc::clone(&auth.accounts);
    tasks.add(prune_task("admin_sessions", CLEANUP_EVERY, move || {
        let a = Arc::clone(&accounts);
        async move { a.prune_sessions().await.map(count) }
    }));
    let audit = Arc::clone(&auth.audit);
    tasks.add(prune_task("audit_logs", CLEANUP_EVERY, move || {
        let a = Arc::clone(&audit);
        async move { a.prune().await.map(count) }
    }));
    let uploads = Arc::clone(jmap.uploads());
    tasks.add(prune_task("uploads", CLEANUP_EVERY, move || {
        let u = Arc::clone(&uploads);
        async move {
            u.cleanup(SystemTime::now())
                .await
                .map(|n| i64::try_from(n).unwrap_or(i64::MAX))
        }
    }));
    let r = Arc::clone(rec);
    tasks.add(prune_task("upstream_metrics", CLEANUP_EVERY, move || {
        let r = Arc::clone(&r);
        async move { r.prune().await.map(count) }
    }));
    let r = Arc::clone(rec);
    tasks.add(Task::new("metrics_flush", FLUSH_EVERY, move |_| {
        let r = Arc::clone(&r);
        async move {
            r.flush().await.map_err(TaskError::from)?;
            Ok(String::new())
        }
    }));
    let store = Arc::clone(push_store);
    tasks.add(prune_task("push_subscriptions", CLEANUP_EVERY, move || {
        let s = Arc::clone(&store);
        async move { s.prune_expired(Utc::now()).await.map(count) }
    }));
    let m = Arc::clone(mgr);
    tasks.add(prune_task("changelog", CLEANUP_EVERY, move || {
        let m = Arc::clone(&m);
        async move { m.trim().await.map(count) }
    }));
    let s = Arc::clone(sending);
    tasks.add(prune_task("submissions", CLEANUP_EVERY, move || {
        let s = Arc::clone(&s);
        async move { s.prune().await }
    }));
    tasks
}

impl App {
    /// Serves the gateway on `listener` until `shutdown` is cancelled. Open EventSource
    /// streams are ended first (they never go idle), then in-flight requests, also those
    /// whose client hung up, get [`super::SHUTDOWN_GRACE`].
    pub async fn serve(
        &self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<(), Error> {
        let jmap = Arc::clone(&self.jmap);
        let requests = self.requests.clone();
        http::serve(
            listener,
            self.router.clone(),
            GO_TIMEOUTS,
            shutdown,
            async move {
                jmap.close().await;
                requests.close();
                requests.wait().await;
            },
        )
        .await
    }

    /// Stops the background jobs and upstreams, writes the pending metrics and ends
    /// all EventSource streams. When it returns, no background task of the gateway
    /// touches the database or the data directory any more; requests still being
    /// served are the caller's, so stop serving before closing the database.
    pub async fn close(&self) {
        self.stop.cancel();
        self.tasks.wait().await;
        self.bg.close();
        self.bg.wait().await;
        self.manager.stop().await;
        self.oauth.shutdown().await;
        self.mail.close().await;
        self.submission.close().await;
        self.jmap.close().await;
        if let Err(e) = self.metrics.flush().await {
            tracing::error!(err = %e, "flush upstream metrics");
        }
    }
}

/// What the root router mounts; `None` leaves a part unmounted.
pub(super) struct Routes {
    pub(super) client_ip: ClientIpFn,
    pub(super) health: Health,
    pub(super) admin: Option<AdminRoutes>,
    pub(super) jmap: Option<Arc<Server>>,
    pub(super) czlmail: Option<CzlmailConfig>,
    pub(super) web: Option<admin_web::AdminWeb>,
}

/// The admin API: the handlers in `router::admin_routes` plus the upstream and
/// overview endpoints.
pub(super) struct AdminRoutes {
    pub(super) admin: Arc<Admin>,
    pub(super) upstreams: Arc<Upstreams>,
    pub(super) overview: Arc<Overview>,
    /// Runs the admin handlers, see [`middleware::run_to_completion`].
    pub(super) requests: TaskTracker,
}

/// The gateway's root router: health, the admin API and OAuth callback, the
/// well-known files, JMAP and the admin pages; anything else is a JSON 404.
pub(super) fn new_router(r: Routes) -> Router {
    let mut app = Router::new()
        .route("/healthz", get(health::health))
        .with_state(r.health);
    if let Some(a) = r.admin {
        let session_routes =
            admin_upstreams::routes(a.upstreams).merge(admin_overview::routes(a.overview));
        // Every admin route writes or answers small JSON; none streams.
        app = app.merge(
            router::admin_routes(a.admin, session_routes).layer(from_fn_with_state(
                a.requests,
                middleware::run_to_completion,
            )),
        );
    }
    if let Some(c) = r.czlmail {
        app = app.route(
            "/.well-known/czlmail.json",
            get(wellknown::czlmail_config).with_state(c),
        );
    }
    if let Some(j) = r.jmap {
        // The JMAP handlers enforce their own limits (10 MB requests, 50 MB uploads).
        app = app.merge(j.router().layer(DefaultBodyLimit::disable()));
    }
    if let Some(web) = r.web {
        app = admin_web::mount(app, web);
    }
    let app = app
        .fallback(not_found)
        .method_not_allowed_fallback(not_found);
    middleware::common(app, r.client_ip)
}

async fn not_found() -> Response {
    ApiError::NOT_FOUND.into_response()
}

//! Rows of the gateway's SQLite databases, mapped column by column to the schema the Go
//! gateway created. These are database rows, never serialized to clients.
//!
//! Columns without `NOT NULL` are `Option`: GORM writes the zero value (`""`, `0`,
//! false, Go's zero time) for every field it inserts, but rows that existed before a
//! column was added hold NULL there. Treat `None` like the zero value, as Go reads it.
//!
//! `gateway.sqlite` holds everything except the per-upstream index tables in
//! [`mailindex`], which live in `data/upstreams/<accountId>.sqlite`.

mod admin_session;
mod app_password;
mod audit_log;
mod gotime;
pub mod mailindex;
mod meta;
mod metric;
mod oauth_app;
mod push_subscription;
mod submission;
mod upstream;
mod user;

pub use admin_session::AdminSession;
pub use app_password::AppPassword;
pub use audit_log::AuditLog;
pub use gotime::GoTime;
pub use meta::{META_MASTER_KEY_CHECK, META_MASTER_KEY_VERSION, Meta, Setting};
pub use metric::UpstreamMetricHour;
pub use oauth_app::OAuthApp;
pub use push_subscription::PushSubscription;
pub use submission::{
    EmailSubmission, IDENTITY_ALIAS, IDENTITY_PRIMARY, IDENTITY_PROVIDER, Identity, ObjectChange,
    ObjectChangeFloor,
};
pub use upstream::{
    PROXY_CUSTOM, PROXY_FOLLOW, PROXY_NONE, UPSTREAM_KIND_GMAIL, UPSTREAM_KIND_IMAP,
    UPSTREAM_KIND_MICROSOFT, Upstream,
};
pub use user::{ROLE_ADMIN, ROLE_OWNER, ROLE_USER, User};

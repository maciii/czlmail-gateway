//! A gateway user's upstream mailboxes as JMAP accounts. An account never leaves
//! the Session because its upstream fails: its upstream capability reports the
//! status instead.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use serde_json::json;
use serde_json::value::{RawValue, to_raw_value};
use sqlx::SqlitePool;

use super::upstream_manager::UpstreamManager;
use crate::model::GoTime;
use crate::model::{UPSTREAM_KIND_GMAIL, Upstream};
use crate::pkg::jmapserver::{
    Account, AccountSource, BoxError, CODE_UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_PAUSED,
    CODE_UPSTREAM_SYNCING, CODE_UPSTREAM_UNREACHABLE, InitialSync, MAX_SIZE_UPLOAD,
    UPSTREAM_AUTH_REQUIRED, UPSTREAM_CAPABILITY, UPSTREAM_PAUSED, UPSTREAM_SYNCING,
    UPSTREAM_UNREACHABLE, UpstreamInfo, UserSession,
};

/// JMAP capabilities of upstream accounts (RFC 8621).
pub const MAIL_CAPABILITY: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION_CAPABILITY: &str = "urn:ietf:params:jmap:submission";

/// The account source of the JMAP server.
pub struct UpstreamAccounts {
    db: SqlitePool,
    mgr: Arc<UpstreamManager>,
    admin_url: String,
}

impl UpstreamAccounts {
    /// `admin_url` is the admin's base URL (".../admin/"), for re-authorisation links.
    pub fn new(db: SqlitePool, mgr: Arc<UpstreamManager>, admin_url: &str) -> Self {
        Self {
            db,
            mgr,
            admin_url: admin_url.to_owned(),
        }
    }

    /// The Session part of one user. The username is the user's email.
    pub async fn session(&self, user_public_id: &str) -> Result<UserSession, BoxError> {
        let user: Option<(i64, String)> =
            sqlx::query_as("SELECT id, email FROM users WHERE public_id = ? ORDER BY id LIMIT 1")
                .bind(user_public_id)
                .fetch_optional(&self.db)
                .await?;
        let Some((user_id, email)) = user else {
            // Deleted between authentication and now: nothing to show.
            return Ok(UserSession::default());
        };
        let rows: Vec<Upstream> =
            sqlx::query_as("SELECT * FROM upstreams WHERE user_id = ? ORDER BY id")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?;
        let mut us = UserSession {
            username: email,
            ..UserSession::default()
        };
        for row in &rows {
            let mut caps: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
            caps.insert(MAIL_CAPABILITY.to_owned(), mail_account_capability(row)?);
            caps.insert(
                SUBMISSION_CAPABILITY.to_owned(),
                to_raw_value(&json!({"maxDelayedSend": 0, "submissionExtensions": {}}))?,
            );
            caps.insert(
                UPSTREAM_CAPABILITY.to_owned(),
                to_raw_value(&self.upstream_info(row))?,
            );
            us.accounts.insert(
                row.public_id.clone(),
                Account {
                    name: row.name.clone(),
                    is_personal: true,
                    is_read_only: false,
                    account_capabilities: caps,
                },
            );
            if row.is_default {
                for cap in [MAIL_CAPABILITY, SUBMISSION_CAPABILITY] {
                    us.primary_accounts
                        .insert(cap.to_owned(), row.public_id.clone());
                }
            }
        }
        Ok(us)
    }

    fn upstream_info(&self, row: &Upstream) -> UpstreamInfo {
        let st = self.mgr.status(row);
        let mut info = UpstreamInfo {
            kind: row.kind.clone(),
            status: st.state.clone(),
            status_since: st.since.unwrap_or_else(|| GoTime::zero().0),
            code: None,
            reauth_url: None,
            initial_sync: None,
        };
        if info.status.is_empty() {
            info.status = UPSTREAM_SYNCING.to_owned();
        }
        let code = match info.status.as_str() {
            UPSTREAM_SYNCING => {
                info.initial_sync = Some(st.progress.unwrap_or(InitialSync { done: 0, total: 0 }));
                CODE_UPSTREAM_SYNCING
            }
            UPSTREAM_AUTH_REQUIRED => {
                info.reauth_url = Some(format!(
                    "{}upstreams/{}",
                    self.admin_url,
                    crate::service::oauth::path_escape(&row.public_id)
                ));
                CODE_UPSTREAM_AUTH_REQUIRED
            }
            UPSTREAM_PAUSED => CODE_UPSTREAM_PAUSED,
            UPSTREAM_UNREACHABLE if st.code == 0 => CODE_UPSTREAM_UNREACHABLE,
            UPSTREAM_UNREACHABLE => st.code,
            _ => 0,
        };
        if code != 0 {
            info.code = Some(code);
        }
        info
    }
}

impl AccountSource for UpstreamAccounts {
    fn user_session<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<UserSession, BoxError>> {
        Box::pin(self.session(user_id))
    }
}

fn mail_account_capability(row: &Upstream) -> Result<Box<RawValue>, serde_json::Error> {
    // Sorting and paging come from the index (service/mail), which has every
    // sortable field, so the options do not depend on the server's SORT.
    let sorts = [
        "receivedAt",
        "sentAt",
        "size",
        "subject",
        "from",
        "to",
        "hasKeyword",
        "allInThreadHaveKeyword",
        "someInThreadHaveKeyword",
    ];
    // IMAP: one folder per message. Gmail: labels, any number (null).
    let per_email = if row.kind == UPSTREAM_KIND_GMAIL {
        serde_json::Value::Null
    } else {
        json!(1)
    };
    to_raw_value(&json!({
        "maxMailboxesPerEmail": per_email,
        "maxMailboxDepth": null,
        "maxSizeMailboxName": 490,
        "maxSizeAttachmentsPerEmail": MAX_SIZE_UPLOAD,
        "emailQuerySortOptions": sorts,
        "mayCreateTopLevelMailbox": true,
    }))
}

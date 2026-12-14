//! The Microsoft 365 / Outlook.com upstream: the IMAP engine against
//! outlook.office365.com with XOAUTH2 on both IMAP and SMTP.
//!
//! Exchange Online speaks plain IMAP4rev1 with IDLE, MOVE, UIDPLUS and SASL-IR,
//! but no CONDSTORE, QRESYNC, NOTIFY, OBJECTID or LIST-STATUS, so the engine
//! runs its basic tier: IDLE on INBOX, STATUS polling for the other folders,
//! and the nightly deep compare. Folder roles come from the SPECIAL-USE
//! attributes Exchange puts on LIST lines (without advertising the
//! capability) and, failing that, from the names (Sent Items, Deleted Items,
//! Junk Email, Archive and their translations).

mod oauth;
mod token_errors;

#[cfg(test)]
mod fake_test;
#[cfg(test)]
mod microsoft_test;

use std::error::Error as StdError;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::BoxFuture;

pub use oauth::{
    ADMIN_CONSENT_URL, AUTHORITY_HOST, AUTHORIZE_URL, CALLBACK_PATH, IdClaims, IdTokenError,
    PERSONAL_TENANT, SCOPES, TOKEN_URL, admin_consent_link, consumer_address, endpoints,
    generated_address, mailbox_address, parse_id_token,
};
pub use token_errors::{TokenClass, TokenError, parse_token_error};

use super::{Config, Error, ErrorKind, ProbePart, ProbeReport, Upstream, imap};
use crate::pkg::imapc;
use crate::service::mailindex::Store;

/// IMAP server of Exchange Online, the same for work and personal accounts.
pub const IMAP_HOST: &str = "outlook.office365.com";
pub const IMAP_PORT: u16 = 993;
/// SMTP submission server of work and school accounts.
pub const SMTP_HOST: &str = "smtp.office365.com";
pub const SMTP_PORT: u16 = 587;
/// Outlook.com's submission server for personal Microsoft accounts (same port
/// and STARTTLS); work and school accounts use [`SMTP_HOST`].
pub const SMTP_HOST_PERSONAL: &str = "smtp-mail.outlook.com";

/// A microsoft upstream without an OAuth token source cannot sign in.
#[derive(Debug, thiserror::Error)]
#[error("microsoft upstream has no OAuth token")]
struct NoToken;

fn no_token() -> Error {
    super::classify("microsoft", NoToken)
}

/// Fills the Exchange Online servers and the mailbox address as the user name
/// wherever `cfg` leaves them empty. Explicit values win, which is how the
/// tests point the upstream at a local stand-in.
pub fn with_defaults(mut cfg: Config) -> Config {
    if cfg.imap.host.is_empty() {
        cfg.imap.host = IMAP_HOST.into();
        cfg.imap.port = IMAP_PORT;
        cfg.imap.tls = imapc::TLS_IMPLICIT.into();
    }
    if cfg.smtp.host.is_empty() {
        cfg.smtp.host = SMTP_HOST.into();
        cfg.smtp.port = SMTP_PORT;
        cfg.smtp.tls = imapc::TLS_STARTTLS.into();
    }
    if cfg.imap.username.is_empty() {
        cfg.imap.username.clone_from(&cfg.email);
    }
    if cfg.smtp.username.is_empty() {
        cfg.smtp.username.clone_from(&cfg.imap.username);
    }
    // XOAUTH2 only: never fall back to a password.
    cfg.imap.password.clear();
    cfg.smtp.password.clear();
    cfg
}

/// The `upstream::Factory` of the microsoft kind.
pub fn new(cfg: Config, idx: Arc<Store>) -> Result<Arc<dyn Upstream>, Error> {
    if cfg.access_token.is_none() {
        return Err(no_token());
    }
    let nc = Arc::new(NotConnected::default());
    let sign_in: imap::SignInFn = Arc::new(move |c, cfg| {
        let nc = Arc::clone(&nc);
        Box::pin(async move { nc.classify(sign_in(c, cfg).await, cfg) })
    });
    let opts = imap::Options {
        sign_in: Some(sign_in),
        ..imap::Options::default()
    };
    Ok(imap::new_with_options(with_defaults(cfg), idx, opts))
}

/// How many sign-ins in a row may end in "User is authenticated but not
/// connected" before the mailbox stops at authRequired. Right after an
/// account's first authorisation Exchange answers so for a few minutes; with
/// the runner's backoff (5 s doubling to 5 min) eight tries cover about ten
/// minutes.
pub const NOT_CONNECTED_RETRIES: u32 = 8;

/// Counts consecutive "authenticated but not connected" sign-ins of one upstream.
#[derive(Debug, Default)]
struct NotConnected {
    n: Mutex<u32>,
}

impl NotConnected {
    /// Counts a sign-in result: "not connected" is retried (unreachable) until
    /// NOT_CONNECTED_RETRIES in a row, then authRequired, both with code 40313.
    fn classify(&self, res: Result<(), Error>, cfg: &Config) -> Result<(), Error> {
        let mut n = self.n.lock().unwrap_or_else(PoisonError::into_inner);
        let err = match res {
            Ok(()) => {
                *n = 0;
                return Ok(());
            }
            Err(e) if !is_not_connected(&e) => return Err(e),
            Err(e) => e,
        };
        *n += 1;
        let kind = if *n >= NOT_CONNECTED_RETRIES {
            ErrorKind::Auth
        } else {
            ErrorKind::Unreachable
        };
        // The XOAUTH2 user= is the first thing to compare with the account
        // the token belongs to (logged at authorisation); never the token.
        tracing::warn!(
            account = %cfg.account_id,
            user = %cfg.imap.username,
            token_account = %token_owner(cfg),
            attempt = *n,
            err = %err,
            "microsoft imap not connected"
        );
        Err(Error::new(kind, "sign in", err).with_code(CODE_PROBE_IMAP_DISABLED))
    }
}

async fn sign_in(c: &mut imapc::Client, cfg: &Config) -> Result<(), Error> {
    let Some(access_token) = &cfg.access_token else {
        return Err(no_token());
    };
    let tok = access_token().await?;
    let res = c
        .login_xoauth2(&cfg.imap.username, &tok)
        .await
        .map_err(|e| super::classify("sign in", e));
    if let Err(e) = &res
        && !is_not_connected(e)
    {
        // The XOAUTH2 user= next to the account of the grant it used; never
        // the token. "Not connected" is logged by NotConnected::classify.
        tracing::warn!(
            account = %cfg.account_id,
            user = %cfg.imap.username,
            token_account = %token_owner(cfg),
            err = %e,
            "microsoft imap sign in"
        );
    }
    res
}

/// Reports Exchange's "User is authenticated but not connected": the token
/// was accepted but the mailbox cannot be opened for it. Seen when the XOAUTH2
/// user is not the mailbox the token belongs to (another account picked at
/// authorisation, an alias that is not the primary address), when IMAP is off
/// or the account must first be verified at outlook.live.com, and for a few
/// minutes after a new account's first authorisation.
pub fn is_not_connected(err: &(dyn StdError + 'static)) -> bool {
    err.to_string()
        .to_lowercase()
        .contains("authenticated but not connected")
}

/// The `upstream::Prober` of the microsoft kind: the IMAP test with the
/// Exchange defaults, plus readable codes for the two tenant settings that
/// most often block a working token.
pub fn prober(cfg: Config) -> BoxFuture<'static, Result<ProbeReport, Error>> {
    Box::pin(async move {
        if cfg.access_token.is_none() {
            return Err(no_token());
        }
        let mut rep = imap::probe(&with_defaults(cfg)).await;
        annotate(&mut rep.imap);
        if let Some(s) = &mut rep.smtp {
            annotate(s);
        }
        Ok(rep)
    })
}

/// The tenant (or the mailbox) has SMTP AUTH turned off ("5.7.139 ...
/// SmtpClientAuthentication is disabled").
pub const CODE_PROBE_SMTP_AUTH_DISABLED: i64 = 40312;
/// The token was accepted but Exchange will not open the mailbox ("User is
/// authenticated but not connected", see [`is_not_connected`]). Also the
/// status code of a mailbox stopped by it.
pub const CODE_PROBE_IMAP_DISABLED: i64 = 40313;

fn annotate(p: &mut ProbePart) {
    if p.ok {
        return;
    }
    let d = p.detail.to_lowercase();
    if d.contains("5.7.139") || d.contains("smtpclientauthentication is disabled") {
        p.code = CODE_PROBE_SMTP_AUTH_DISABLED;
        p.msg = "smtp_auth_disabled".into();
    } else if d.contains("authenticated but not connected") {
        p.code = CODE_PROBE_IMAP_DISABLED;
        p.msg = "mailbox_not_connected".into();
    }
}

/// The account of the grant the sign-in used, for logs.
fn token_owner(cfg: &Config) -> String {
    cfg.token_owner
        .as_ref()
        .map_or_else(|| "-".to_owned(), |f| f())
}

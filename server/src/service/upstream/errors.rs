use std::error::Error as StdError;
use std::io;

use super::ProbePart;
use super::send::SmtpReply;
use crate::pkg::jmapserver::{
    CODE_UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_RATE_LIMITED, CODE_UPSTREAM_UNREACHABLE,
    UPSTREAM_AUTH_REQUIRED, UPSTREAM_UNREACHABLE,
};
use crate::pkg::{imapc, netx};

/// Any error, kept as the cause of a classified failure.
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Classes of upstream failures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Network, proxy, TLS, timeout, server 5xx or BYE. Retried with backoff.
    #[default]
    Unreachable,
    /// The server explicitly rejected the credentials. Not retried.
    Auth,
    /// The provider limits the gateway ([LIMIT], THROTTLED). Retried slowly.
    Throttled,
    /// The server refused one operation (NO: folder exists, quota, unknown
    /// message). The connection is fine; the caller reports a SetError.
    Rejected,
}

/// A classified upstream failure. `err` keeps the original for logs and the
/// admin; clients only ever see the public code.
#[derive(Debug, thiserror::Error)]
#[error("{op}: {err}")]
pub struct Error {
    pub kind: ErrorKind,
    pub op: String,
    #[source]
    pub err: BoxError,
    /// When set, the public status code instead of the kind's default (a
    /// provider-specific condition the admin can act on, e.g. 40313).
    pub code: i64,
}

/// An email or mailbox id is not in the index, or the message is gone from
/// the server. Implementations wrap it in an [`Error`] of
/// [`ErrorKind::Rejected`] (see [`Error::not_found`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, thiserror::Error)]
#[error("upstream: not found")]
pub struct NotFound;

impl Error {
    pub fn new(kind: ErrorKind, op: impl Into<String>, err: impl Into<BoxError>) -> Self {
        Self {
            kind,
            op: op.into(),
            err: err.into(),
            code: 0,
        }
    }

    /// Sets the public code.
    #[must_use]
    pub fn with_code(mut self, code: i64) -> Self {
        self.code = code;
        self
    }

    /// [`NotFound`] as a rejected operation.
    pub fn not_found(op: impl Into<String>) -> Self {
        Self::new(ErrorKind::Rejected, op, NotFound)
    }

    /// Reports whether [`NotFound`] is the cause.
    pub fn is_not_found(&self) -> bool {
        chain_any(&*self.err, |e| e.is::<NotFound>())
    }

    /// The jmapserver upstream status for the kind: (state, code).
    pub fn status(&self) -> (&'static str, i64) {
        let (state, mut code) = match self.kind {
            ErrorKind::Auth => (UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_AUTH_REQUIRED),
            ErrorKind::Throttled => (UPSTREAM_UNREACHABLE, CODE_UPSTREAM_RATE_LIMITED),
            _ => (UPSTREAM_UNREACHABLE, CODE_UPSTREAM_UNREACHABLE),
        };
        if self.code != 0 {
            code = self.code;
        }
        (state, code)
    }

    pub fn is_kind(&self, k: ErrorKind) -> bool {
        self.kind == k
    }
}

impl From<imapc::Error> for Error {
    fn from(e: imapc::Error) -> Self {
        classify("imap", e)
    }
}

impl From<crate::service::mailindex::Error> for Error {
    fn from(e: crate::service::mailindex::Error) -> Self {
        classify("index", e)
    }
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        classify("index", e)
    }
}

/// Wraps `err` as an [`Error`], keeping an existing one (also when it is the
/// cause of `err`).
pub fn classify(op: &str, err: impl Into<BoxError>) -> Error {
    let err = err.into();
    match err.downcast::<Error>() {
        Ok(e) => *e,
        Err(err) => {
            if let Some(ue) = find::<Error>(&*err) {
                let (kind, code, op) = (ue.kind, ue.code, ue.op.clone());
                return Error {
                    kind,
                    op,
                    err,
                    code,
                };
            }
            Error {
                kind: kind_of(&*err),
                op: op.to_owned(),
                err,
                code: 0,
            }
        }
    }
}

/// Reports whether `err` is, or is caused by, an [`Error`] of kind `k`.
pub fn is_kind(err: &(dyn StdError + 'static), k: ErrorKind) -> bool {
    find::<Error>(err).is_some_and(|e| e.kind == k)
}

/// Visits `err` and its causes, looking inside `io::Error`s too (their
/// `source` skips the wrapped error).
pub(crate) fn chain_any<'a>(
    err: &'a (dyn StdError + 'static),
    mut f: impl FnMut(&'a (dyn StdError + 'static)) -> bool,
) -> bool {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if f(e) {
            return true;
        }
        if let Some(ie) = e.downcast_ref::<io::Error>()
            && let Some(inner) = ie.get_ref()
        {
            let inner: &(dyn StdError + 'static) = inner;
            if f(inner) {
                return true;
            }
            cur = inner.source();
            continue;
        }
        cur = e.source();
    }
    false
}

/// The first error of type `T` in `err`'s chain.
pub(crate) fn find<'a, T: StdError + 'static>(err: &'a (dyn StdError + 'static)) -> Option<&'a T> {
    let mut out = None;
    chain_any(err, |e| {
        out = e.downcast_ref::<T>();
        out.is_some()
    });
    out
}

/// The IMAP status answer in `err`'s chain.
pub(crate) fn find_status<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a imapc::StatusError> {
    let mut out = None;
    chain_any(err, |e| {
        out = e.downcast_ref::<imapc::StatusError>().or_else(|| {
            e.downcast_ref::<imapc::Error>()
                .and_then(imapc::Error::status)
        });
        out.is_some()
    });
    out
}

/// The dial failure in `err`'s chain (imapc keeps it transparent).
pub(crate) fn find_netx<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a netx::Error> {
    let mut out = None;
    chain_any(err, |e| {
        out = e
            .downcast_ref::<netx::Error>()
            .or_else(|| match e.downcast_ref::<imapc::Error>() {
                Some(imapc::Error::Dial(ne)) => Some(ne),
                _ => None,
            });
        out.is_some()
    });
    out
}

fn kind_of(err: &(dyn StdError + 'static)) -> ErrorKind {
    if let Some(se) = find_status(err) {
        return imap_kind(se);
    }
    if let Some(tp) = find::<SmtpReply>(err) {
        return match tp.code {
            535 | 534 => ErrorKind::Auth,
            421 | 450 | 451 | 452 | 454 => {
                if contains_any(&tp.msg, &["rate", "too many", "throttl"]) {
                    ErrorKind::Throttled
                } else {
                    ErrorKind::Unreachable
                }
            }
            c if c >= 500 => ErrorKind::Rejected,
            _ => ErrorKind::Unreachable,
        };
    }
    // Certificate failures and everything else: retried.
    ErrorKind::Unreachable
}

/// Maps a NO / BAD / BYE answer. Only an explicit rejection of the sign-in is
/// [`ErrorKind::Auth`]; anything ambiguous is retried.
fn imap_kind(se: &imapc::StatusError) -> ErrorKind {
    match se.code.to_ascii_uppercase().as_str() {
        "AUTHENTICATIONFAILED" | "AUTHORIZATIONFAILED" | "EXPIRED" => return ErrorKind::Auth,
        "OVERQUOTA" => return ErrorKind::Rejected,
        "LIMIT" | "THROTTLED" => return ErrorKind::Throttled,
        "UNAVAILABLE" | "INUSE" | "SERVERBUG" => return ErrorKind::Unreachable,
        _ => {}
    }
    if contains_any(
        &se.text,
        &[
            "throttl",
            "too many simultaneous",
            "rate limit",
            "bandwidth limit",
        ],
    ) {
        return ErrorKind::Throttled;
    }
    // Exchange Online accepts the token, then answers every command with this
    // while it cannot open the mailbox: IMAP is off for it, or — seen right
    // after a personal account's first authorisation — the mailbox is not
    // ready yet. A new sign-in would not help either way, so it is retried
    // with backoff (the status detail and the connection test, 40313, say what
    // it is).
    if contains_any(&se.text, &["authenticated but not connected"]) {
        return ErrorKind::Unreachable;
    }
    if se.status == "BYE" {
        return ErrorKind::Unreachable;
    }
    if se.command == "LOGIN" || se.command == "AUTHENTICATE" {
        if se.status == "NO" {
            return ErrorKind::Auth;
        }
        return ErrorKind::Unreachable;
    }
    if se.status == "NO" {
        return ErrorKind::Rejected;
    }
    ErrorKind::Unreachable // BAD: a gateway bug or a server oddity; retry later
}

fn contains_any(s: &str, subs: &[&str]) -> bool {
    let s = s.to_lowercase();
    subs.iter().any(|x| s.contains(x))
}

/// Public codes for connection tests, by failure.
pub const CODE_PROBE_AUTH: i64 = 40110;
pub const CODE_PROBE_UNREACHABLE: i64 = 50210;
pub const CODE_PROBE_PROXY: i64 = 50211;
pub const CODE_PROBE_TLS: i64 = 50212;
pub const CODE_PROBE_PRIVATE: i64 = 40311;
pub const CODE_PROBE_THROTTLED: i64 = 42910;
pub const CODE_PROBE_REJECTED: i64 = 50213;

fn is_tls(err: &(dyn StdError + 'static)) -> bool {
    chain_any(err, |e| {
        e.is::<rustls::Error>()
            || matches!(e.downcast_ref::<imapc::Error>(), Some(imapc::Error::Tls(_)))
    })
}

fn is_timeout(err: &(dyn StdError + 'static)) -> bool {
    chain_any(err, |e| {
        e.is::<tokio::time::error::Elapsed>()
            || matches!(
                e.downcast_ref::<imapc::Error>(),
                Some(imapc::Error::Timeout(_))
            )
            || e.downcast_ref::<io::Error>()
                .is_some_and(|ie| ie.kind() == io::ErrorKind::TimedOut)
    }) || find_netx(err).is_some_and(netx::Error::is_timeout)
}

fn is_eof(err: &(dyn StdError + 'static)) -> bool {
    chain_any(err, |e| {
        matches!(e.downcast_ref::<imapc::Error>(), Some(imapc::Error::Closed))
            || e.downcast_ref::<io::Error>()
                .is_some_and(|ie| ie.kind() == io::ErrorKind::UnexpectedEof)
    })
}

/// Fills a [`ProbePart`] for `err`.
pub fn probe_failure(err: &(dyn StdError + 'static)) -> ProbePart {
    let (code, msg) = probe_code(err);
    ProbePart {
        code,
        msg: msg.to_owned(),
        detail: err.to_string(),
        ..ProbePart::default()
    }
}

fn probe_code(err: &(dyn StdError + 'static)) -> (i64, &'static str) {
    let ne = find_netx(err);
    if ne.is_some_and(netx::Error::is_private_address) {
        return (CODE_PROBE_PRIVATE, "private_network_not_allowed");
    }
    if ne.is_some_and(netx::Error::is_proxy) {
        return (CODE_PROBE_PROXY, "proxy_failed");
    }
    if is_tls(err) {
        return (CODE_PROBE_TLS, "tls_failed");
    }
    let kind = find::<Error>(err).map_or_else(|| kind_of(err), |e| e.kind);
    match kind {
        ErrorKind::Auth => return (CODE_PROBE_AUTH, "authentication_failed"),
        ErrorKind::Throttled => return (CODE_PROBE_THROTTLED, "rate_limited"),
        _ => {}
    }
    if is_timeout(err) {
        return (CODE_PROBE_UNREACHABLE, "timeout");
    }
    if is_eof(err) {
        return (CODE_PROBE_UNREACHABLE, "connection_closed");
    }
    if kind == ErrorKind::Rejected {
        return (CODE_PROBE_REJECTED, "server_rejected");
    }
    (CODE_PROBE_UNREACHABLE, "unreachable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(command: &str, status: &str, code: &str, text: &str) -> imapc::Error {
        imapc::Error::Status(imapc::StatusError {
            command: command.into(),
            status: status.into(),
            code: code.into(),
            text: text.into(),
        })
    }

    #[test]
    fn test_classify() {
        let cases: Vec<(BoxError, ErrorKind)> = vec![
            (
                st("LOGIN", "NO", "", "Invalid credentials").into(),
                ErrorKind::Auth,
            ),
            (
                st("AUTHENTICATE", "NO", "AUTHENTICATIONFAILED", "").into(),
                ErrorKind::Auth,
            ),
            (
                st("LOGIN", "NO", "UNAVAILABLE", "").into(),
                ErrorKind::Unreachable,
            ),
            (st("SELECT", "NO", "LIMIT", "").into(), ErrorKind::Throttled),
            (
                st("FETCH", "BYE", "", "Too many simultaneous connections").into(),
                ErrorKind::Throttled,
            ),
            (
                st("CREATE", "NO", "ALREADYEXISTS", "").into(),
                ErrorKind::Rejected,
            ),
            (
                io::Error::from(io::ErrorKind::UnexpectedEof).into(),
                ErrorKind::Unreachable,
            ),
        ];
        for (err, kind) in cases {
            let text = err.to_string();
            assert_eq!(classify("x", err).kind, kind, "{text}");
        }
    }

    #[test]
    fn classify_keeps_existing() {
        let e = Error::new(ErrorKind::Auth, "sign in", NotFound).with_code(40313);
        let c = classify("other", e);
        assert_eq!(
            (c.kind, c.code, c.op.as_str()),
            (ErrorKind::Auth, 40313, "sign in")
        );
        assert_eq!(c.status(), (UPSTREAM_AUTH_REQUIRED, 40313));
        assert!(c.is_not_found());
        assert!(is_kind(&c, ErrorKind::Auth));
    }

    #[test]
    fn smtp_kinds() {
        let r = |code, msg: &str| {
            classify(
                "smtp",
                SmtpReply {
                    code,
                    msg: msg.into(),
                },
            )
            .kind
        };
        assert_eq!(r(535, "bad credentials"), ErrorKind::Auth);
        assert_eq!(r(421, "Too many connections"), ErrorKind::Throttled);
        assert_eq!(r(451, "try later"), ErrorKind::Unreachable);
        assert_eq!(r(550, "no such user"), ErrorKind::Rejected);
    }

    #[test]
    fn probe_codes() {
        let p = probe_failure(&st("LOGIN", "NO", "AUTHENTICATIONFAILED", "bad"));
        assert_eq!((p.code, p.msg.as_str()), (40110, "authentication_failed"));
        let p = probe_failure(&imapc::Error::Dial(netx::Error::PrivateAddress(
            "127.0.0.1".into(),
        )));
        assert_eq!(
            (p.code, p.msg.as_str()),
            (40311, "private_network_not_allowed")
        );
        let p = probe_failure(&classify(
            "connect",
            imapc::Error::Dial(netx::Error::Proxy(netx::ProxyError::AuthFailed)),
        ));
        assert_eq!((p.code, p.msg.as_str()), (50211, "proxy_failed"));
        let p = probe_failure(&imapc::Error::Io(io::ErrorKind::UnexpectedEof.into()));
        assert_eq!((p.code, p.msg.as_str()), (50210, "connection_closed"));
        let p = probe_failure(&imapc::Error::Timeout(std::time::Duration::from_secs(1)));
        assert_eq!((p.code, p.msg.as_str()), (50210, "timeout"));
        let p = probe_failure(&imapc::Error::Tls(io::Error::other(
            rustls::Error::General("x".into()),
        )));
        assert_eq!((p.code, p.msg.as_str()), (50212, "tls_failed"));
        let p = probe_failure(&st("SELECT", "NO", "", "nope"));
        assert_eq!((p.code, p.msg.as_str()), (50213, "server_rejected"));
    }
}

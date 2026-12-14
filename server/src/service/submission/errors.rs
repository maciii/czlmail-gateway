use serde::Serialize;
use serde_json::{Map, Value};

use super::Service;
use crate::pkg::jmapserver::{
    CODE_UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_UNREACHABLE, UPSTREAM_AUTH_REQUIRED,
    UPSTREAM_UNREACHABLE, UpstreamError,
};
use crate::service::upstream::{self, ErrorKind, SendError};

/// A JMAP SetError with optional extra members.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct SetError(Map<String, Value>);

impl SetError {
    pub(super) fn new(typ: &str, description: &str) -> Self {
        let mut m = Map::new();
        m.insert("type".to_owned(), Value::from(typ));
        if !description.is_empty() {
            m.insert("description".to_owned(), Value::from(description));
        }
        Self(m)
    }

    /// Adds an extra member.
    pub(super) fn with(mut self, key: &str, v: impl Into<Value>) -> Self {
        self.0.insert(key.to_owned(), v.into());
        self
    }

    pub(super) fn type_(&self) -> &str {
        self.get_str("type")
    }

    pub(super) fn description(&self) -> &str {
        self.get_str("description")
    }

    fn get_str(&self, key: &str) -> &str {
        self.0.get(key).and_then(Value::as_str).unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }
}

pub(super) fn invalid_properties(description: &str, props: &[&str]) -> SetError {
    let e = SetError::new("invalidProperties", description);
    match props.first() {
        Some(p) if !p.is_empty() => e.with("properties", props.to_vec()),
        _ => e,
    }
}

pub(super) fn unavailable(status: &str, code: i64) -> SetError {
    let u = UpstreamError {
        status: status.to_owned(),
        code,
    };
    SetError::new(
        "serverUnavailable",
        "The mailbox server is unavailable; retry later.",
    )
    .with(
        "czlUpstream",
        serde_json::to_value(u).unwrap_or(Value::Null),
    )
}

/// Maps a failure of an upstream read or write (fetching the draft, filing
/// it) to a SetError.
pub(super) fn upstream_set_error(err: &upstream::Error) -> SetError {
    if err.is_kind(ErrorKind::Rejected) {
        return invalid_properties(
            "The email cannot be read from the mailbox server.",
            &["emailId"],
        );
    }
    let (st, code) = err.status();
    unavailable(st, code)
}

fn rate_limit() -> SetError {
    SetError::new(
        "rateLimit",
        "The mail server is not accepting mail right now; retry later.",
    )
}

fn forbidden_to_send() -> SetError {
    SetError::new("forbiddenToSend", "The mail server refused the message.")
}

impl Service {
    /// Maps a refusal of a provider API ([`upstream::MessageSender`]), which
    /// reports classified errors.
    pub(super) fn api_send_set_error(&self, account_id: &str, err: upstream::Error) -> SetError {
        match err.kind {
            ErrorKind::Auth => {
                self.mgr.fail(account_id, err);
                unavailable(UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_AUTH_REQUIRED)
            }
            ErrorKind::Throttled => rate_limit(),
            ErrorKind::Rejected => forbidden_to_send(),
            ErrorKind::Unreachable => {
                let (st, code) = err.status();
                unavailable(st, code)
            }
        }
    }

    /// Maps a refused SMTP delivery. The server's reply text is never part of
    /// it; the caller logs it.
    pub(super) fn send_set_error(&self, account_id: &str, se: SendError) -> SetError {
        let auth = se.code == 535
            || se
                .err
                .as_deref()
                .is_some_and(|e| upstream::is_kind(e, ErrorKind::Auth));
        if auth {
            // The mailbox needs signing in again: the runner turns authRequired.
            self.mgr.fail(
                account_id,
                upstream::Error::new(ErrorKind::Auth, "smtp auth", se),
            );
            return unavailable(UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_AUTH_REQUIRED);
        }
        if !se.rejected.is_empty() {
            let mut addrs: Vec<String> = se.rejected.keys().cloned().collect();
            addrs.sort();
            return SetError::new(
                "invalidRecipients",
                "The mail server refused some recipients.",
            )
            .with("invalidRecipients", addrs);
        }
        if se.code == 552 {
            return SetError::new(
                "tooLarge",
                "The message is larger than the mail server accepts.",
            );
        }
        if se.temporary() {
            return rate_limit();
        }
        if se.code >= 500 && se.stage == upstream::STAGE_MAIL {
            return SetError::new(
                "forbiddenMailFrom",
                "The mail server does not allow this sender address.",
            );
        }
        if se.code >= 500 && (se.stage == upstream::STAGE_DATA || se.stage == upstream::STAGE_RCPT)
        {
            return forbidden_to_send();
        }
        unavailable(UPSTREAM_UNREACHABLE, CODE_UPSTREAM_UNREACHABLE)
    }
}

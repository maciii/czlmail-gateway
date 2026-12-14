use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use chrono::{Local, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWrite;

use super::address;
use super::changes::{self, KIND_CREATED, TYPE_EMAIL_SUBMISSION};
use super::errors::{SetError, invalid_properties, upstream_set_error};
use super::identities::{covered, new_id};
use super::message::{Header, domain_of, message_id, outgoing, parse_header};
use super::on_success::EmailPlan;
use super::{
    DUPLICATE_WINDOW, MAX_MESSAGE_SIZE, MAX_RECIPIENTS, Service, chrono_duration, go_json,
};
use crate::database;
use crate::model::{EmailSubmission, GoTime};
use crate::pkg::jmapserver::Call;
use crate::service::cpu_bound;
use crate::service::upstream::{
    DeliveryResult, Outgoing, SendError, SendOptions, Sender, Upstream,
};

/// A JMAP Address of an Envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct EnvelopeAddress {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub parameters: Option<BTreeMap<String, Option<String>>>,
}

/// The SMTP envelope of a submission.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Envelope {
    #[serde(rename = "mailFrom", default)]
    pub mail_from: EnvelopeAddress,
    #[serde(rename = "rcptTo", default)]
    pub rcpt_to: Option<Vec<EnvelopeAddress>>,
}

impl Envelope {
    fn rcpts(&self) -> &[EnvelopeAddress] {
        self.rcpt_to.as_deref().unwrap_or_default()
    }
}

/// One EmailSubmission/set create.
#[derive(Debug, Default, Deserialize)]
pub(super) struct CreateArgs {
    #[serde(rename = "identityId", default)]
    pub identity_id: String,
    #[serde(rename = "emailId", default)]
    pub email_id: String,
    #[serde(default)]
    pub envelope: Option<Envelope>,
    // Server-set or unsupported properties a client may still send.
    #[serde(rename = "undoStatus", default)]
    pub undo_status: Option<String>,
    #[serde(rename = "sendAt", default)]
    pub send_at: Option<String>,
}

/// A JMAP DeliveryStatus.
#[derive(Serialize)]
struct DeliveryStatus {
    #[serde(rename = "smtpReply")]
    smtp_reply: &'static str,
    delivered: &'static str,
    displayed: &'static str,
}

/// What a submission needs to know about its upstream.
pub(super) struct SendTarget {
    pub account_id: String,
    pub upstream: Arc<dyn Upstream>,
    /// The upstream's sent-copy strategy.
    pub sent_copy: String,
}

/// A delivered message, as recorded.
struct Sent<'a> {
    identity_id: &'a str,
    email_id: &'a str,
    thread_id: &'a str,
    /// SHA-256 of the draft as fetched.
    hash: &'a str,
    message_id: &'a str,
}

/// The draft is larger than [`MAX_MESSAGE_SIZE`].
#[derive(Debug, thiserror::Error)]
#[error("message too large")]
struct TooLarge;

/// Collects a message up to a size.
struct LimitWriter {
    buf: Vec<u8>,
    left: u64,
    exceeded: bool,
}

impl AsyncWrite for LimitWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, p: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = u64::try_from(p.len()).unwrap_or(u64::MAX);
        if n > this.left {
            this.exceeded = true;
            return Poll::Ready(Err(io::Error::other(TooLarge)));
        }
        this.left -= n;
        this.buf.extend_from_slice(p);
        Poll::Ready(Ok(p.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Turns a "#creationId" reference into the id created earlier in the request.
fn resolve(id: &str, call: &Call) -> Option<String> {
    match id.strip_prefix('#') {
        Some(r) => call.created_id(r),
        None => Some(id.to_owned()),
    }
}

impl Service {
    /// Sends one submission. It returns the stored submission, or for a
    /// duplicate the earlier one with true, or a SetError.
    pub(super) async fn create(
        &self,
        t: &SendTarget,
        call: &Call,
        args: &CreateArgs,
        mut plan: Option<&mut EmailPlan>,
    ) -> Result<(EmailSubmission, bool), SetError> {
        if args.undo_status.as_ref().is_some_and(|s| s != "final") {
            return Err(invalid_properties(
                "Delayed sending is not supported.",
                &["undoStatus"],
            ));
        }
        if args.send_at.is_some() {
            return Err(invalid_properties(
                "Delayed sending is not supported (maxDelayedSend is 0).",
                &["sendAt"],
            ));
        }
        let mut email_id = match resolve(&args.email_id, call) {
            Some(id) if !id.is_empty() => id,
            _ => return Err(invalid_properties("Unknown emailId.", &["emailId"])),
        };
        if let Some(p) = plan.as_deref_mut() {
            p.email_id.clone_from(&email_id);
        }
        let identity_id = match resolve(&args.identity_id, call) {
            Some(id) if !id.is_empty() => id,
            _ => return Err(invalid_properties("Unknown identityId.", &["identityId"])),
        };
        let Ok(idents) = self.identities.list(&t.account_id).await else {
            return Err(SetError::new("serverFail", ""));
        };
        if !idents.iter().any(|i| i.public_id == identity_id) {
            return Err(invalid_properties("Unknown identityId.", &["identityId"]));
        }

        let idx = t.upstream.index();
        let thread: Option<String> = sqlx::query_scalar(
            "SELECT thread_id FROM emails WHERE id = ? AND orphaned_from = '' LIMIT 1",
        )
        .bind(&email_id)
        .fetch_optional(idx.db())
        .await
        .ok()
        .flatten();
        let Some(mut thread_id) = thread else {
            return Err(invalid_properties(
                "The email does not exist.",
                &["emailId"],
            ));
        };
        let mut w = LimitWriter {
            buf: Vec::new(),
            left: MAX_MESSAGE_SIZE,
            exceeded: false,
        };
        if let Err(e) = t.upstream.fetch_raw(&email_id, &mut w).await {
            if w.exceeded {
                return Err(SetError::new(
                    "tooLarge",
                    "The message is larger than the gateway sends.",
                ));
            }
            tracing::warn!(account = %t.account_id, email = %email_id, err = %e, "fetch draft for sending");
            return Err(upstream_set_error(&e));
        }
        let raw = w.buf;
        let hashed = cpu_bound(raw.len(), move || {
            let hash = hex::encode(Sha256::digest(&raw));
            (raw, hash)
        })
        .await;
        let (raw, hash) = match hashed {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(account = %t.account_id, email = %email_id, err = %e, "hash draft");
                return Err(SetError::new("serverFail", ""));
            }
        };
        let h = parse_header(&raw);

        // Duplicate guard: the same content again, or the same message after
        // the server's Sent copy took over the draft's id (its bytes differ,
        // its Message-ID does not).
        let _guard = self
            .lock_key(&format!("{}\0{email_id}", t.account_id))
            .await;
        if let Some(dup) = self
            .find_duplicate(&t.account_id, &email_id, &hash, h.as_ref().ok())
            .await
        {
            tracing::info!(account = %t.account_id, email = %email_id, submission = %dup.public_id,
                "duplicate submission answered with the first one");
            return Ok((dup, true));
        }
        let Ok(h) = h else {
            return Err(SetError::new(
                "invalidEmail",
                "The email's header cannot be parsed.",
            ));
        };
        let Some(first_from) = h.from.first() else {
            return Err(SetError::new(
                "forbiddenFrom",
                "The email has no From address.",
            ));
        };
        if h.from.iter().chain(&h.sender).any(|a| !covered(&idents, a)) {
            return Err(SetError::new(
                "forbiddenFrom",
                "The From or Sender address is not one of this account's identities.",
            ));
        }
        let env = envelope_of(args.envelope.as_ref(), &h)?;
        if !covered(&idents, &env.mail_from.email) {
            return Err(SetError::new(
                "forbiddenMailFrom",
                "The envelope sender is not one of this account's identities.",
            ));
        }

        if let Some(ms) = t.upstream.as_message_sender() {
            // A provider API (Gmail): recipients come from the header, the
            // provider strips Bcc and files the Sent copy under the draft's id
            // itself.
            if !envelope_of(None, &h).is_ok_and(|derived| same_recipients(&env, &derived)) {
                return Err(invalid_properties(
                    "This mailbox sends to the header's recipients only.",
                    &["envelope"],
                ));
            }
            let opts = SendOptions {
                draft_email_id: email_id.clone(),
                ..SendOptions::default()
            };
            let res = match ms.send_message(&raw, &opts).await {
                Ok(res) => res,
                Err(e) => {
                    tracing::warn!(account = %t.account_id, email = %email_id, err = %e, "send failed");
                    return Err(self.api_send_set_error(&t.account_id, e));
                }
            };
            if !res.email_id.is_empty() {
                email_id = res.email_id;
                if let Some(p) = plan.as_deref_mut() {
                    p.email_id.clone_from(&email_id);
                }
            }
            if !res.thread_id.is_empty() {
                thread_id = res.thread_id;
            }
            let sent = Sent {
                identity_id: &identity_id,
                email_id: &email_id,
                thread_id: &thread_id,
                hash: &hash,
                message_id: &h.message_id,
            };
            return Ok((self.record(t, &sent, &env).await, false));
        }

        let now = Local::now();
        let msg_id = message_id(&h, &domain_of(first_from));
        let msg = Outgoing {
            email_id: email_id.clone(),
            mail_from: env.mail_from.email.clone(),
            rcpt_to: env.rcpts().iter().map(|r| r.email.clone()).collect(),
            raw: outgoing(&raw, &h, &msg_id, &now, true),
            message_id: msg_id.clone(),
        };
        let Some(sender) = t.upstream.as_sender() else {
            return Err(SetError::new(
                "forbiddenToSend",
                "This account cannot send mail.",
            ));
        };
        if let Some(p) = plan.as_deref_mut() {
            p.message_id.clone_from(&msg_id);
            if h.message_id.is_empty() || !h.has_date {
                // Sent shows what was delivered (with the added headers; Bcc kept).
                p.own_copy = Some(outgoing(&raw, &h, &msg_id, &now, false));
            }
            p.prepare(t).await;
        }
        if let Err(se) = self.send(sender, &msg).await {
            if let Some(p) = plan {
                p.cancel();
            }
            let err = se.err.as_ref().map(ToString::to_string).unwrap_or_default();
            tracing::warn!(account = %t.account_id, email = %email_id, stage = se.stage, code = se.code,
                reply = %se.reply, err = %err, "send refused");
            return Err(self.send_set_error(&t.account_id, se));
        }
        let sent = Sent {
            identity_id: &identity_id,
            email_id: &email_id,
            thread_id: &thread_id,
            hash: &hash,
            message_id: &msg_id,
        };
        Ok((self.record(t, &sent, &env).await, false))
    }

    async fn find_duplicate(
        &self,
        account_id: &str,
        email_id: &str,
        hash: &str,
        h: Option<&Header>,
    ) -> Option<EmailSubmission> {
        let cut = GoTime(Utc::now() - chrono_duration(DUPLICATE_WINDOW));
        let msg_id = h.map(|h| h.message_id.as_str()).unwrap_or_default();
        let q = if msg_id.is_empty() {
            sqlx::query_as(
                "SELECT * FROM email_submissions WHERE account_id = ? AND email_id = ? \
                 AND created_at > ? AND content_hash = ? ORDER BY id DESC LIMIT 1",
            )
            .bind(account_id)
            .bind(email_id)
            .bind(cut)
            .bind(hash)
        } else {
            sqlx::query_as(
                "SELECT * FROM email_submissions WHERE account_id = ? AND email_id = ? \
                 AND created_at > ? AND (content_hash = ? OR message_id = ?) ORDER BY id DESC LIMIT 1",
            )
            .bind(account_id)
            .bind(email_id)
            .bind(cut)
            .bind(hash)
            .bind(msg_id)
        };
        q.fetch_optional(&self.db).await.ok().flatten()
    }

    /// Stores a sent submission and logs its creation.
    async fn record(&self, t: &SendTarget, sent: &Sent<'_>, env: &Envelope) -> EmailSubmission {
        let status: BTreeMap<&str, DeliveryStatus> = env
            .rcpts()
            .iter()
            .map(|r| {
                (
                    r.email.as_str(),
                    DeliveryStatus {
                        smtp_reply: "250 2.0.0 Accepted",
                        delivered: "queued",
                        displayed: "unknown",
                    },
                )
            })
            .collect();
        let now = GoTime::now();
        let mut row = EmailSubmission {
            id: 0,
            public_id: new_id("s"),
            account_id: t.account_id.clone(),
            identity_id: sent.identity_id.to_owned(),
            email_id: sent.email_id.to_owned(),
            thread_id: sent.thread_id.to_owned(),
            envelope: go_json(env),
            send_at: now,
            undo_status: "final".to_owned(),
            delivery_status: go_json(&status),
            content_hash: sent.hash.to_owned(),
            message_id: Some(sent.message_id.to_owned()),
            created_at: now,
        };
        match self.insert(&mut row).await {
            Ok(id) => row.id = id,
            // Sent but not recorded: the client must not retry, so report success.
            Err(e) => {
                tracing::error!(account = %t.account_id, email = %sent.email_id, err = %e, "store submission");
            }
        }
        row
    }

    async fn insert(&self, row: &mut EmailSubmission) -> Result<i64, super::Error> {
        let mut tx = database::begin_immediate(&self.db).await?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO email_submissions (public_id, account_id, identity_id, email_id, thread_id, \
             envelope, send_at, undo_status, delivery_status, content_hash, message_id, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&row.public_id)
        .bind(&row.account_id)
        .bind(&row.identity_id)
        .bind(&row.email_id)
        .bind(&row.thread_id)
        .bind(&row.envelope)
        .bind(row.send_at)
        .bind(&row.undo_status)
        .bind(&row.delivery_status)
        .bind(&row.content_hash)
        .bind(&row.message_id)
        .bind(row.created_at)
        .fetch_one(&mut *tx)
        .await?;
        changes::record(
            &mut tx,
            &row.account_id,
            TYPE_EMAIL_SUBMISSION,
            &row.public_id,
            KIND_CREATED,
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Delivers msg, retrying temporary failures.
    async fn send(&self, sender: &dyn Sender, msg: &Outgoing) -> Result<DeliveryResult, SendError> {
        let delays = self.opts.retry_delays.as_deref().unwrap_or_default();
        let mut attempt = 0;
        loop {
            match sender.send(msg).await {
                Err(se) if se.temporary() && attempt < delays.len() => {
                    tokio::time::sleep(delays[attempt]).await;
                    attempt += 1;
                }
                res => return res,
            }
        }
    }
}

/// Compares envelope recipient sets, case-insensitively.
fn same_recipients(a: &Envelope, b: &Envelope) -> bool {
    let (a, b) = (a.rcpts(), b.rcpts());
    if a.len() != b.len() {
        return false;
    }
    let set: Vec<String> = a.iter().map(|r| r.email.to_lowercase()).collect();
    b.iter().all(|r| set.contains(&r.email.to_lowercase()))
}

/// Validates the client's envelope or derives one from the header: Sender
/// (else the first From) and every To, Cc and Bcc address once.
pub(super) fn envelope_of(input: Option<&Envelope>, h: &Header) -> Result<Envelope, SetError> {
    let mut seen: Vec<String> = Vec::new();
    let mut rcpts = Vec::new();
    let mail_from = match input {
        Some(e) => {
            let unsupported =
                || invalid_properties("SMTP parameters are not supported.", &["envelope"]);
            if e.mail_from
                .parameters
                .as_ref()
                .is_some_and(|p| !p.is_empty())
            {
                return Err(unsupported());
            }
            if address::parse_address(&e.mail_from.email).is_err() {
                return Err(invalid_properties(
                    "Invalid envelope sender.",
                    &["envelope"],
                ));
            }
            for r in e.rcpts() {
                if r.parameters.as_ref().is_some_and(|p| !p.is_empty()) {
                    return Err(unsupported());
                }
                if address::parse_address(&r.email).is_err() {
                    return Err(
                        SetError::new("invalidRecipients", "Invalid recipient address.")
                            .with("invalidRecipients", vec![r.email.clone()]),
                    );
                }
                let k = r.email.to_lowercase();
                if !seen.contains(&k) {
                    seen.push(k);
                    rcpts.push(r.email.clone());
                }
            }
            e.mail_from.email.clone()
        }
        None => {
            let from = h
                .sender
                .first()
                .or(h.from.first())
                .cloned()
                .unwrap_or_default();
            for a in h.to.iter().chain(&h.cc).chain(&h.bcc) {
                let k = a.to_lowercase();
                if !a.is_empty() && !seen.contains(&k) {
                    seen.push(k);
                    rcpts.push(a.clone());
                }
            }
            from
        }
    };
    if rcpts.is_empty() {
        return Err(SetError::new(
            "noRecipients",
            "The message has no recipients.",
        ));
    }
    if rcpts.len() > MAX_RECIPIENTS {
        return Err(
            SetError::new("tooManyRecipients", "The message has too many recipients.")
                .with("maxRecipients", MAX_RECIPIENTS),
        );
    }
    let addr = |email: String| EnvelopeAddress {
        email,
        parameters: None,
    };
    Ok(Envelope {
        mail_from: addr(mail_from),
        rcpt_to: Some(rcpts.into_iter().map(addr).collect()),
    })
}

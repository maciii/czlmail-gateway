use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use super::Service;
use super::email_create::keyword_list;
use super::email_get::{EMAIL_PROPERTIES, index_object, parse_props};
use super::message::load_messages;
use crate::service::mailindex::{Address, Store, TYPE_EMAIL, decode_addresses};

/// An email that just arrived on an upstream, for push notifications
/// (`jmapserver::Server::new_mail` takes the same fields).
#[derive(Debug, Clone, Default)]
pub struct NewMail {
    pub account_id: String,
    pub mailbox_ids: Vec<String>,
    pub keywords: Vec<String>,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub subject: String,
    /// The index-only properties in the JSON shape of Email/get.
    pub email: BTreeMap<String, Value>,
    /// The account's Email state after the delivery.
    pub state: String,
}

/// The Email properties a push may carry; all come from the index.
const PUSH_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
];

impl Service {
    /// The upstream manager's delivery hook: emails the sync engine found new
    /// in an upstream. It runs under the index write lock, so the work
    /// happens on another task.
    pub fn delivered(
        self: &Arc<Self>,
        user_id: &str,
        account_id: &str,
        idx: Arc<Store>,
        email_ids: Vec<String>,
    ) {
        if self.opts.on_new_mail.is_none() || email_ids.is_empty() {
            return;
        }
        let s = Arc::clone(self);
        let (user_id, account_id) = (user_id.to_string(), account_id.to_string());
        self.deliveries.spawn(async move {
            s.deliver(&user_id, &account_id, &idx, &email_ids).await;
        });
    }

    /// Waits for new-mail notifications in flight. Call it after the upstream
    /// manager has stopped, so no new deliveries start.
    pub async fn close(&self) {
        self.deliveries.close();
        self.deliveries.wait().await;
    }

    async fn deliver(&self, user_id: &str, account_id: &str, idx: &Store, ids: &[String]) {
        let Some(notify) = &self.opts.on_new_mail else {
            return;
        };
        let msgs = match load_messages(idx.db(), ids).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(account = %account_id, err = %e, "new mail notification");
                return;
            }
        };
        // Folders whose new messages are not "new mail": copies the user's own
        // clients store (sent, drafts) and what the server filed away.
        let quiet: Vec<String> = match sqlx::query_scalar(
            "SELECT id FROM mailboxes WHERE role IN ('sent', 'drafts', 'trash', 'junk')",
        )
        .fetch_all(idx.db())
        .await
        {
            Ok(q) => q,
            Err(e) => {
                tracing::warn!(account = %account_id, err = %e, "new mail notification");
                return;
            }
        };
        let state = idx.state(TYPE_EMAIL).unwrap_or_default();
        let props = PUSH_PROPERTIES.iter().map(|s| (*s).to_string()).collect();
        let Ok(props) = parse_props(Some(&props), EMAIL_PROPERTIES, &[], "id") else {
            return;
        };
        let mut out = Vec::new();
        for id in ids {
            let Some(m) = msgs.get(id) else { continue };
            if m.mailboxes.is_empty() || m.mailboxes.iter().any(|b| quiet.contains(b)) {
                continue;
            }
            let obj = index_object(&props, m);
            let kw: std::collections::HashMap<String, bool> =
                super::common::keyword_set(&m.row.keywords);
            out.push(NewMail {
                account_id: account_id.to_string(),
                mailbox_ids: m.mailboxes.clone(),
                keywords: keyword_list(kw.keys()),
                from: decode_addresses(&m.row.from),
                to: decode_addresses(&m.row.to),
                cc: decode_addresses(&m.row.cc),
                bcc: decode_addresses(&m.row.bcc),
                subject: m.row.subject.clone(),
                email: obj.into_iter().collect(),
                state: state.clone(),
            });
        }
        if !out.is_empty() {
            notify(user_id, out);
        }
    }
}

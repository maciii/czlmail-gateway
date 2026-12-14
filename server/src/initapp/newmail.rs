use std::sync::{Arc, Weak};

use crate::pkg::jmapserver::{self, EmailAddress, Server};
use crate::service::mail::{self, OnNewMailFn};
use crate::service::mailindex::Address;

/// Hands emails delivered into an upstream to push notifications (the mail service
/// already left out Sent, Drafts, Trash and Junk). The Email state change itself is
/// published by the upstream manager like any other index commit.
pub(super) fn new_mail_notifier(jmap: &Arc<Server>) -> OnNewMailFn {
    // Weak: the server holds the mail methods, which hold this.
    let jmap: Weak<Server> = Arc::downgrade(jmap);
    Arc::new(move |user_id: &str, mails: Vec<mail::NewMail>| {
        let Some(jmap) = jmap.upgrade() else {
            return;
        };
        let out = mails
            .into_iter()
            .map(|m| jmapserver::NewMail {
                account_id: m.account_id,
                mailbox_ids: m.mailbox_ids,
                keywords: m.keywords,
                from: addrs(m.from),
                to: addrs(m.to),
                cc: addrs(m.cc),
                bcc: addrs(m.bcc),
                subject: m.subject,
                email: m.email,
                state: m.state,
            })
            .collect();
        jmap.new_mail(user_id, out);
    })
}

fn addrs(list: Vec<Address>) -> Vec<EmailAddress> {
    list.into_iter()
        .map(|a| EmailAddress {
            name: a.name,
            email: a.email,
        })
        .collect()
}

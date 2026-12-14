use std::time::{Duration, Instant};

use crate::pkg::imapc::{
    self, Arg, Client, FetchOptions, Message, STORE_ADD, STORE_REMOVE, SelectOptions, Status,
    TlsMode, UidSet,
};
use crate::pkg::netx;

use super::server::{User, rand_hex};

/// A signed-in IMAP session that sets up mailbox state for a test. Failures
/// panic. The connection closes when it is dropped.
pub struct Mailbox {
    pub c: Client,
}

async fn connect(addr: &str) -> Result<Client, imapc::Error> {
    let dialer = netx::new(netx::Options {
        allow_private: true,
        timeout: Duration::from_secs(3),
        ..netx::Options::default()
    });
    imapc::dial(
        &dialer,
        addr,
        imapc::Options {
            tls: TlsMode::None,
            timeout: Duration::from_secs(10),
            ..imapc::Options::default()
        },
    )
    .await
}

impl User {
    /// Signs the user in. The servers may still be starting when CI begins, so
    /// it retries for a few seconds before failing.
    pub async fn dial(&self) -> Mailbox {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut c = loop {
            match connect(&self.server.addr).await {
                Ok(c) => break c,
                Err(e) if Instant::now() > deadline => {
                    panic!("imaptest: connect {}: {e}", self.server.addr)
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(300)).await,
            }
        };
        if let Err(e) = c.login(&self.name, &self.password).await {
            panic!("imaptest: login {}: {e}", self.name);
        }
        Mailbox { c }
    }
}

impl Mailbox {
    /// Creates a mailbox (folder).
    pub async fn create(&mut self, name: &str) {
        if let Err(e) = self.c.create(name).await {
            panic!("imaptest: create {name:?}: {e}");
        }
    }

    /// Deletes a mailbox and the messages in it.
    pub async fn delete(&mut self, name: &str) {
        self.unselect().await;
        if let Err(e) = self.c.delete(name).await {
            panic!("imaptest: delete {name:?}: {e}");
        }
    }

    /// Deletes the mailbox and creates one with the same name, which gives it
    /// a new UIDVALIDITY. It returns the old and new UIDVALIDITY.
    pub async fn recreate(&mut self, name: &str) -> (u32, u32) {
        let before = self.uid_validity(name).await;
        self.delete(name).await;
        self.create(name).await;
        let after = self.uid_validity(name).await;
        if after == before {
            panic!("imaptest: recreate {name:?} kept UIDVALIDITY {before}");
        }
        (before, after)
    }

    /// The mailbox's UIDVALIDITY.
    pub async fn uid_validity(&mut self, name: &str) -> u32 {
        self.status(name).await.uid_validity
    }

    /// Message count, UIDNEXT, UIDVALIDITY and unseen count.
    pub async fn status(&mut self, name: &str) -> Status {
        match self.c.status(name).await {
            Ok(st) => st,
            Err(e) => panic!("imaptest: status {name:?}: {e}"),
        }
    }

    /// Stores `raw` in the mailbox with the given flags and returns its UID.
    pub async fn append(&mut self, name: &str, raw: &[u8], flags: &[&str]) -> u32 {
        let now = chrono::Utc::now().fixed_offset();
        match self.c.append(name, flags, Some(now), raw).await {
            Ok(Some(au)) => au.uid,
            Ok(None) => panic!("imaptest: append {name:?}: no APPENDUID"),
            Err(e) => panic!("imaptest: append {name:?}: {e}"),
        }
    }

    /// Appends [`sample`]`(subject)` and returns its UID.
    pub async fn append_sample(&mut self, name: &str, subject: &str, flags: &[&str]) -> u32 {
        self.append(name, &sample(subject), flags).await
    }

    /// Adds flags to one message.
    pub async fn add_flags(&mut self, name: &str, uid: u32, flags: &[&str]) {
        self.store(name, uid, STORE_ADD, flags).await;
    }

    /// Removes flags from one message.
    pub async fn remove_flags(&mut self, name: &str, uid: u32, flags: &[&str]) {
        self.store(name, uid, STORE_REMOVE, flags).await;
    }

    async fn store(&mut self, name: &str, uid: u32, mode: &str, flags: &[&str]) {
        self.select_box(name).await;
        if let Err(e) = self.c.store(&UidSet(vec![uid]), mode, flags, None).await {
            panic!("imaptest: store {name:?} uid {uid}: {e}");
        }
    }

    /// Moves one message and returns its UID in the destination.
    pub async fn move_to(&mut self, from: &str, uid: u32, to: &str) -> u32 {
        self.select_box(from).await;
        match self.c.move_uids(&UidSet(vec![uid]), to).await {
            Ok(Some(cu)) => match cu.dest.as_slice() {
                [dest] => *dest,
                other => panic!("imaptest: move {from:?} uid {uid}: COPYUID {other:?}"),
            },
            Ok(None) => panic!("imaptest: move {from:?} uid {uid}: no COPYUID"),
            Err(e) => panic!("imaptest: move {from:?} uid {uid} to {to:?}: {e}"),
        }
    }

    /// Copies one message (Dovecot keeps its X-GUID) and returns its UID in the
    /// destination. Copy then expunge is what a server's MOVE looks like to
    /// another session while it runs.
    pub async fn copy(&mut self, from: &str, uid: u32, to: &str) -> u32 {
        self.select_box(from).await;
        match self.c.copy(&UidSet(vec![uid]), to).await {
            Ok(Some(cu)) => match cu.dest.as_slice() {
                [dest] => *dest,
                other => panic!("imaptest: copy {from:?} uid {uid}: COPYUID {other:?}"),
            },
            Ok(None) => panic!("imaptest: copy {from:?} uid {uid}: no COPYUID"),
            Err(e) => panic!("imaptest: copy {from:?} uid {uid} to {to:?}: {e}"),
        }
    }

    /// Permanently removes one message.
    pub async fn expunge(&mut self, name: &str, uid: u32) {
        self.store(name, uid, STORE_ADD, &[r"\Deleted"]).await;
        if let Err(e) = self.c.uid_expunge(&UidSet(vec![uid])).await {
            panic!("imaptest: expunge {name:?} uid {uid}: {e}");
        }
    }

    /// The UIDs in the mailbox, ascending.
    pub async fn uids(&mut self, name: &str) -> Vec<u32> {
        self.select_box(name).await;
        match self.c.search_uids(&[Arg::atom("ALL")]).await {
            Ok(mut set) => {
                set.sort_unstable();
                set.0
            }
            Err(e) => panic!("imaptest: search {name:?}: {e}"),
        }
    }

    /// One message's flags.
    pub async fn flags(&mut self, name: &str, uid: u32) -> Vec<String> {
        self.select_box(name).await;
        let mut msgs: Vec<Message> = Vec::new();
        let res = self
            .c
            .fetch(
                &uid.to_string(),
                &["UID", "FLAGS"],
                FetchOptions {
                    uid: true,
                    ..FetchOptions::default()
                },
                Some(&mut |m: Message| msgs.push(m)),
                None,
            )
            .await;
        if let Err(e) = res {
            panic!("imaptest: fetch {name:?} uid {uid}: {e}");
        }
        match msgs.as_slice() {
            [m] => m.flags.clone(),
            _ => panic!(
                "imaptest: fetch {name:?} uid {uid}: {} messages",
                msgs.len()
            ),
        }
    }

    /// Signs out.
    pub async fn logout(mut self) {
        self.c.logout().await;
    }

    async fn select_box(&mut self, name: &str) {
        if self.c.selected().is_some_and(|mb| mb.name == name) {
            return;
        }
        if let Err(e) = self.c.select(name, SelectOptions::default()).await {
            panic!("imaptest: select {name:?}: {e}");
        }
    }

    async fn unselect(&mut self) {
        let _ = self.c.unselect().await;
    }
}

/// A small RFC 5322 message with a unique Message-ID.
pub fn sample(subject: &str) -> Vec<u8> {
    sample_from("sender@example.test", "rcpt@example.test", subject)
}

/// [`sample`] with explicit addresses.
pub fn sample_from(from: &str, to: &str, subject: &str) -> Vec<u8> {
    let now = chrono::Utc::now();
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {}\r\n\
         Message-ID: <{}.{}@imaptest.invalid>\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         Body of {subject}.\r\n",
        now.format("%a, %d %b %Y %H:%M:%S %z"),
        now.timestamp_nanos_opt().unwrap_or_default(),
        rand_hex(4),
    )
    .into_bytes()
}

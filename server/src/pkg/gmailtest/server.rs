use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::Local;
use tokio::net::TcpListener;
use tokio_util::sync::{CancellationToken, DropGuard};

use super::session::Session;
use super::store::{Message, State, canonical_flag, canonical_label, set_flag, set_label};
use super::{Error, Options};

/// Sees every command line after authentication (tag stripped, literals
/// inlined); see [`Server::set_intercept`].
pub type InterceptFn = dyn Fn(&str) -> String + Send + Sync;

pub(super) struct Shared {
    pub(super) opts: Options,
    state: Mutex<State>,
    intercept: Mutex<Option<Arc<InterceptFn>>>,
    /// Cancelled by [`Server::drop_connections`] and replaced by a fresh one.
    conns: Mutex<CancellationToken>,
}

impl Shared {
    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn intercept(&self) -> Option<Arc<InterceptFn>> {
        self.intercept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A fake Gmail IMAP server for one account. Clones share the server; it
/// stops when the last clone is dropped or [`Server::close`] is called.
#[derive(Clone)]
pub struct Server {
    shared: Arc<Shared>,
    addr: String,
    stop: CancellationToken,
    _guard: Arc<DropGuard>,
}

impl Server {
    /// Starts a server on a loopback port.
    pub async fn new(mut opts: Options) -> Server {
        if opts.account.is_empty() {
            opts.account = "user@gmail.test".to_owned();
        }
        let ln = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("gmailtest: listen: {e}"),
        };
        let addr = match ln.local_addr() {
            Ok(a) => a.to_string(),
            Err(e) => panic!("gmailtest: local address: {e}"),
        };
        let stop = CancellationToken::new();
        let shared = Arc::new(Shared {
            opts,
            state: Mutex::new(State::new()),
            intercept: Mutex::new(None),
            conns: Mutex::new(stop.child_token()),
        });
        tokio::spawn(accept(ln, shared.clone(), stop.clone()));
        Server {
            shared,
            addr,
            _guard: Arc::new(stop.clone().drop_guard()),
            stop,
        }
    }

    /// The host:port to dial (plaintext; the gateway's TLS settings must allow it).
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// The account's address.
    pub fn account(&self) -> &str {
        &self.shared.opts.account
    }

    /// Stops the listener and drops every connection.
    pub fn close(&self) {
        self.stop.cancel();
    }

    /// Closes every client connection without BYE, like a network failure.
    pub fn drop_connections(&self) {
        let mut conns = self
            .shared
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        conns.cancel();
        *conns = self.stop.child_token();
    }

    /// Stores raw as if APPENDed to folder, with IMAP flags such as `\Seen` or
    /// `\Draft`. It returns the message and its UID in that folder.
    pub fn add(&self, folder: &str, raw: &[u8], flags: &[&str]) -> Result<(Message, u32), Error> {
        let mut st = self.shared.lock();
        let idx = st
            .folder_index(folder)
            .filter(|&i| st.folders.get(i).is_some_and(|f| f.selectable()))
            .ok_or_else(|| Error::NoFolder(folder.to_owned()))?;
        let flags: Vec<String> = flags.iter().map(|&f| f.to_owned()).collect();
        let id = st.insert(idx, raw, &flags, Local::now().fixed_offset());
        st.sync();
        let uid = st
            .folders
            .get(idx)
            .and_then(|f| f.uid_of.get(&id).copied())
            .unwrap_or(0);
        let m = st.msgs.get(&id).map(|m| m.snapshot());
        m.map(|m| (m, uid))
            .ok_or_else(|| Error::NoFolder(folder.to_owned()))
    }

    /// [`Server::add`] that panics on an unknown folder; for fixtures.
    pub fn must_add(&self, folder: &str, raw: &[u8], flags: &[&str]) -> (Message, u32) {
        match self.add(folder, raw, flags) {
            Ok(r) => r,
            Err(e) => panic!("{e}"),
        }
    }

    /// Adds and removes labels on a message, as the Gmail web UI would.
    /// Flag-backed labels (\Starred, \Draft) work too. Folders for new user
    /// labels are created.
    pub fn set_labels(&self, m: &Message, add: &[&str], remove: &[&str]) {
        let mut st = self.shared.lock();
        let id = m.gm_msg_id;
        for l in add {
            if let Some(msg) = st.msgs.get_mut(&id) {
                set_label(msg, l, true);
            }
            st.ensure_label_folder(&canonical_label(l));
        }
        for l in remove {
            if let Some(msg) = st.msgs.get_mut(&id) {
                set_label(msg, l, false);
            }
        }
        st.touch(id);
        st.sync();
    }

    /// Adds and removes IMAP flags on a message.
    pub fn set_flags(&self, m: &Message, add: &[&str], remove: &[&str]) {
        let mut st = self.shared.lock();
        let id = m.gm_msg_id;
        if let Some(msg) = st.msgs.get_mut(&id) {
            for f in add {
                set_flag(msg, &canonical_flag(f), true);
            }
            for f in remove {
                set_flag(msg, &canonical_flag(f), false);
            }
        }
        st.touch(id);
        st.sync();
    }

    /// Removes a message from the account permanently.
    pub fn delete(&self, m: &Message) {
        let mut st = self.shared.lock();
        st.delete(m.gm_msg_id);
        st.sync();
    }

    /// The message's UID in folder, or 0 if it is not there.
    pub fn uid(&self, folder: &str, m: &Message) -> u32 {
        let st = self.shared.lock();
        st.folder(folder)
            .and_then(|f| f.uid_of.get(&m.gm_msg_id).copied())
            .unwrap_or(0)
    }

    /// The message with uid in folder, or None.
    pub fn at(&self, folder: &str, uid: u32) -> Option<Message> {
        let st = self.shared.lock();
        let id = *st.folder(folder)?.by_uid.get(&uid)?;
        st.msgs.get(&id).map(|m| m.snapshot())
    }

    /// The message with that X-GM-MSGID, or None.
    pub fn by_gm_msg_id(&self, id: u64) -> Option<Message> {
        self.shared.lock().msgs.get(&id).map(|m| m.snapshot())
    }

    /// X-GM-LABELS of m as Gmail shows them, sorted; empty once it is gone.
    pub fn labels_of(&self, m: &Message) -> Vec<String> {
        let st = self.shared.lock();
        st.msgs
            .get(&m.gm_msg_id)
            .map(|m| m.labels())
            .unwrap_or_default()
    }

    /// The IMAP flags of m, sorted; empty once it is gone.
    pub fn flags_of(&self, m: &Message) -> Vec<String> {
        let st = self.shared.lock();
        st.msgs
            .get(&m.gm_msg_id)
            .map(|m| m.flags())
            .unwrap_or_default()
    }

    /// A folder's UIDVALIDITY, or 0 for an unknown folder.
    pub fn uid_validity(&self, folder: &str) -> u32 {
        self.shared.lock().folder(folder).map_or(0, |f| f.uidv)
    }

    /// Creates a user label (folder).
    pub fn create_label(&self, name: &str) {
        let mut st = self.shared.lock();
        st.ensure_label_folder(name);
        st.sync();
    }

    /// Renumbers a folder under a new UIDVALIDITY, as Gmail occasionally does;
    /// clients must drop what they cached for it.
    pub fn reset_uid_validity(&self, folder: &str) -> Result<(), Error> {
        let mut st = self.shared.lock();
        let idx = st
            .folder_index(folder)
            .filter(|&i| st.folders.get(i).is_some_and(|f| f.selectable()))
            .ok_or_else(|| Error::NoFolder(folder.to_owned()))?;
        st.reset_uid_validity(idx);
        st.sync();
        Ok(())
    }

    /// Installs `f` to see every command line after authentication (tag
    /// stripped, literals inlined). A non-empty return ends that command with
    /// it instead of running it, e.g. "NO [UNAVAILABLE] Temporary System
    /// Error"; "BYE" drops the connection. None removes it.
    pub fn set_intercept(&self, f: Option<Arc<InterceptFn>>) {
        *self
            .shared
            .intercept
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = f;
    }

    /// Files a message sent through the Gmail API under \Sent and returns
    /// (X-GM-MSGID, X-GM-THRID).
    pub(super) fn insert_sent(&self, raw: &[u8]) -> (u64, u64) {
        let mut st = self.shared.lock();
        let idx = st.folder_index(super::SENT_MAIL).unwrap_or(0);
        let id = st.insert(
            idx,
            raw,
            &[r"\Seen".to_owned()],
            Local::now().fixed_offset(),
        );
        st.sync();
        let thr = st.msgs.get(&id).map_or(id, |m| m.gm_thr_id);
        (id, thr)
    }

    /// The number of messages in the account.
    pub(super) fn total(&self) -> usize {
        self.shared.lock().msgs.len()
    }
}

async fn accept(ln: TcpListener, shared: Arc<Shared>, stop: CancellationToken) {
    loop {
        let conn = tokio::select! {
            () = stop.cancelled() => return,
            r = ln.accept() => r,
        };
        let conn = match conn {
            Ok((c, _)) => c,
            // A client that gave up before the accept is not the listener's fault.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(_) => return,
        };
        let cut = shared
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            let (r, w) = conn.into_split();
            let mut session = Session::new(shared);
            tokio::select! {
                () = cut.cancelled() => {}
                () = session.serve(r, w) => {}
            }
        });
    }
}

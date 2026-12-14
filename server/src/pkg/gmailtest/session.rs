use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Local};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use super::parse::{Parser, TokKind, read_command, token_strings};
use super::server::Shared;
use super::store::{DRAFTS, FLAG_DRAFT, FLAG_SEEN, Folder, GMAIL_ROOT, INBOX, Kind, Msg, State};
use super::{go_quote, quote};

const CAPS_PRE_AUTH: &str = "IMAP4rev1 UNSELECT IDLE NAMESPACE ID XLIST CHILDREN X-GM-EXT-1 SASL-IR AUTH=XOAUTH2 AUTH=PLAIN";
const CAPS_AUTH: &str = "IMAP4rev1 UNSELECT IDLE NAMESPACE ID XLIST CHILDREN X-GM-EXT-1 UIDPLUS ENABLE MOVE CONDSTORE LIST-EXTENDED LIST-STATUS LITERAL- SPECIAL-USE";

pub(super) type Reader = BufReader<OwnedReadHalf>;
pub(super) type Writer = OwnedWriteHalf;

/// How a command ended other than with the usual tagged OK.
#[derive(Debug)]
pub(super) enum CmdError {
    /// End the session.
    Bye,
    /// The handler already wrote the tagged reply.
    Answered,
    /// A NO response.
    No(String),
    /// A BAD response.
    Bad(String),
}

pub(super) fn bad(msg: impl Into<String>) -> CmdError {
    CmdError::Bad(msg.into())
}

pub(super) fn no(msg: impl Into<String>) -> CmdError {
    CmdError::No(msg.into())
}

pub(super) type Res = Result<(), CmdError>;

/// One message addressed by a command.
#[derive(Clone, Copy, Debug)]
pub(super) struct Target {
    pub(super) seq: usize,
    pub(super) uid: u32,
    pub(super) id: u64,
}

pub(super) struct Session {
    pub(super) s: Arc<Shared>,
    /// Tag of the command being run.
    pub(super) tag: String,
    authd: bool,
    /// Key of the selected folder.
    pub(super) sel: Option<u64>,
    pub(super) read_only: bool,
    /// UIDs the client knows, in sequence-number order.
    pub(super) view: Vec<u32>,
    /// Modseq up to which the client has been told about flag changes.
    pub(super) seen_mod: u64,
    pub(super) condstore: bool,
    /// Output not yet written to the connection.
    out: Vec<u8>,
}

impl Session {
    pub(super) fn new(s: Arc<Shared>) -> Self {
        Self {
            s,
            tag: String::new(),
            authd: false,
            sel: None,
            read_only: false,
            view: Vec::new(),
            seen_mod: 0,
            condstore: false,
            out: Vec::new(),
        }
    }

    pub(super) fn out(&mut self, line: impl AsRef<[u8]>) {
        self.out.extend_from_slice(line.as_ref());
        self.out.extend_from_slice(b"\r\n");
    }

    async fn flush(&mut self, w: &mut Writer) {
        if !self.out.is_empty() {
            // A failed write shows up as a failed read next.
            let _ = w.write_all(&self.out).await;
            self.out.clear();
        }
    }

    pub(super) async fn serve(&mut self, r: OwnedReadHalf, mut w: Writer) {
        let mut r = BufReader::new(r);
        self.out("* OK Gimap ready for requests from gmailtest");
        self.flush(&mut w).await;
        loop {
            let Ok(line) = read_command(&mut r, &mut w).await else {
                return;
            };
            let (tag, rest) = cut(&line);
            if tag.is_empty() {
                continue;
            }
            let (name, args) = cut(rest);
            let tag = String::from_utf8_lossy(tag).into_owned();
            let name = String::from_utf8_lossy(name).to_ascii_uppercase();
            let bye = self.dispatch(&tag, &name, args, rest, &mut r, &mut w).await;
            self.flush(&mut w).await;
            if bye {
                return;
            }
        }
    }

    /// Runs one command; true ends the session.
    async fn dispatch(
        &mut self,
        tag: &str,
        name: &str,
        args: &[u8],
        full: &[u8],
        r: &mut Reader,
        w: &mut Writer,
    ) -> bool {
        self.tag = tag.to_owned();
        if self.authd
            && let Some(intercept) = self.s.intercept()
        {
            match intercept(&String::from_utf8_lossy(full)).as_str() {
                "" => {}
                "BYE" => return true,
                st => {
                    self.out(format!("{tag} {st}"));
                    return false;
                }
            }
        }
        let mut p = Parser::new(args);
        let res = match name {
            "CAPABILITY" => {
                let caps = self.caps();
                self.out(format!("* CAPABILITY {caps}"));
                Ok(())
            }
            "NOOP" => Ok(()),
            "LOGOUT" => {
                self.out("* BYE LOGOUT Requested");
                self.out(format!("{tag} OK 73 good day (Success)"));
                return true;
            }
            "ID" => {
                self.out(r#"* ID ("name" "gmailtest" "vendor" "czlmail")"#);
                Ok(())
            }
            "LOGIN" => {
                self.login(tag, &mut p);
                return false;
            }
            "AUTHENTICATE" => return self.authenticate(tag, &mut p, r, w).await,
            _ if !self.authd => {
                self.out(format!("{tag} BAD command not valid before authentication"));
                return false;
            }
            "IDLE" => self.idle(r, w).await,
            _ => self.auth_command(name, &mut p),
        };
        match res {
            Ok(()) => {}
            Err(CmdError::Bye) => return true,
            Err(CmdError::Answered) => return false,
            Err(CmdError::No(msg)) => {
                self.out(format!("{tag} NO {msg}"));
                return false;
            }
            Err(CmdError::Bad(msg)) => {
                self.out(format!("{tag} BAD {msg}"));
                return false;
            }
        }
        if !matches!(name, "FETCH" | "STORE" | "SEARCH" | "LOGOUT")
            && (name != "UID" || !self.s.opts.lazy_exists)
        {
            self.push_updates();
        }
        if self.authd || matches!(name, "CAPABILITY" | "NOOP" | "ID") {
            self.out(format!("{tag} OK {name} completed (Success)"));
        }
        false
    }

    fn caps(&self) -> String {
        if !self.authd {
            return CAPS_PRE_AUTH.to_owned();
        }
        if self.s.opts.object_id {
            return format!("{CAPS_AUTH} OBJECTID");
        }
        CAPS_AUTH.to_owned()
    }

    fn auth_command(&mut self, name: &str, p: &mut Parser<'_>) -> Res {
        match name {
            "NAMESPACE" => self.out(r#"* NAMESPACE (("" "/")) NIL NIL"#),
            "ENABLE" => {
                let toks = p.all()?;
                let mut enabled = Vec::new();
                for t in &toks {
                    if t.is_atom("CONDSTORE") {
                        self.condstore = true;
                        enabled.push("CONDSTORE");
                    }
                }
                self.out(format!("* ENABLED {}", enabled.join(" ")));
            }
            "LIST" | "XLIST" => return self.list(p, name == "XLIST"),
            "LSUB" => return self.list(p, false),
            "STATUS" => return self.status(p),
            "SELECT" | "EXAMINE" => return self.select_folder(p, name == "EXAMINE"),
            "CREATE" => return self.create(p),
            "DELETE" => return self.delete_folder(p),
            "RENAME" => return self.rename(p),
            "SUBSCRIBE" | "UNSUBSCRIBE" => {}
            "APPEND" => return self.append(p),
            "CLOSE" | "UNSELECT" => {
                if !self.has_selection() {
                    return Err(bad("no folder selected"));
                }
                if name == "CLOSE" && !self.read_only {
                    self.expunge(None);
                }
                self.sel = None;
            }
            "FETCH" | "STORE" | "SEARCH" | "COPY" | "MOVE" | "EXPUNGE" => {
                return self.selected(name, false, p);
            }
            "UID" => {
                let sub = p.str()?.to_ascii_uppercase();
                return self.selected(&sub, true, p);
            }
            _ => return Err(bad(format!("unknown command {name}"))),
        }
        Ok(())
    }

    fn has_selection(&self) -> bool {
        self.sel
            .is_some_and(|k| self.s.lock().folder_by_key(k).is_some())
    }

    fn selected(&mut self, name: &str, uid: bool, p: &mut Parser<'_>) -> Res {
        if !self.has_selection() {
            return Err(bad("no folder selected"));
        }
        match name {
            "FETCH" => self.fetch(p, uid),
            "STORE" => self.store(p, uid),
            "SEARCH" => self.search(p, uid),
            "COPY" | "MOVE" => self.copy_move(p, uid, name == "MOVE"),
            "EXPUNGE" => {
                if !uid {
                    self.expunge(None);
                    return Ok(());
                }
                let set = p.str()?;
                let ns = super::parse::parse_num_set(&set)?;
                self.expunge(Some(ns));
                Ok(())
            }
            _ => Err(bad(format!("unknown command UID {name}"))),
        }
    }

    fn login(&mut self, tag: &str, p: &mut Parser<'_>) {
        let (Ok(user), Ok(pass)) = (p.str(), p.str()) else {
            self.out(format!("{tag} BAD LOGIN needs user and password"));
            return;
        };
        let o = &self.s.opts;
        let ok =
            !o.password.is_empty() && user.eq_ignore_ascii_case(&o.account) && pass == o.password;
        self.finish_auth(tag, ok);
    }

    fn finish_auth(&mut self, tag: &str, ok: bool) {
        if !ok {
            self.out(format!(
                "{tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)"
            ));
            return;
        }
        self.authd = true;
        let caps = self.caps();
        let account = self.s.opts.account.clone();
        self.out(format!(
            "{tag} OK [CAPABILITY {caps}] {account} authenticated (Success)"
        ));
    }

    /// Reads one client line, without CRLF; None when the connection ended.
    async fn read_line(r: &mut Reader) -> Option<String> {
        let mut line = Vec::new();
        match r.read_until(b'\n', &mut line).await {
            Ok(n) if n > 0 && line.last() == Some(&b'\n') => {}
            _ => return None,
        }
        let s = String::from_utf8_lossy(&line);
        Some(s.trim_end_matches(['\r', '\n']).to_owned())
    }

    async fn authenticate(
        &mut self,
        tag: &str,
        p: &mut Parser<'_>,
        r: &mut Reader,
        w: &mut Writer,
    ) -> bool {
        let Ok(mech) = p.str() else {
            self.out(format!("{tag} BAD AUTHENTICATE needs a mechanism"));
            return false;
        };
        let ir = match p.str() {
            Ok(ir) => ir,
            Err(_) => {
                self.out("+ ");
                self.flush(w).await;
                let Some(line) = Self::read_line(r).await else {
                    return true;
                };
                line
            }
        };
        if ir == "*" {
            self.out(format!("{tag} BAD authentication cancelled"));
            return false;
        }
        let Ok(raw) = STANDARD.decode(&ir) else {
            self.out(format!("{tag} BAD invalid base64"));
            return false;
        };
        let raw = String::from_utf8_lossy(&raw).into_owned();
        match mech.to_ascii_uppercase().as_str() {
            "PLAIN" => {
                let parts: Vec<&str> = raw.split('\0').collect();
                let o = &self.s.opts;
                let ok = parts.len() == 3
                    && !o.password.is_empty()
                    && parts
                        .get(1)
                        .is_some_and(|u| u.eq_ignore_ascii_case(&o.account))
                    && parts.get(2).is_some_and(|pw| *pw == o.password);
                self.finish_auth(tag, ok);
            }
            "XOAUTH2" => {
                let (user, tok) = parse_xoauth2(&raw);
                let o = &self.s.opts;
                let ok = o.tokens.as_ref().is_some_and(|v| {
                    v.validate(tok).is_some_and(|owner| {
                        owner.eq_ignore_ascii_case(&o.account)
                            && user.eq_ignore_ascii_case(&o.account)
                    })
                });
                if !ok {
                    // Gmail sends an error challenge first and fails after the
                    // client's empty reply.
                    let detail = STANDARD.encode(
                        r#"{"status":"400","schemes":"Bearer","scope":"https://mail.google.com/"}"#,
                    );
                    self.out(format!("+ {detail}"));
                    self.flush(w).await;
                    if Self::read_line(r).await.is_none() {
                        return true;
                    }
                }
                self.finish_auth(tag, ok);
            }
            _ => self.out(format!("{tag} NO [CANNOT] unsupported mechanism")),
        }
        false
    }

    fn list(&mut self, p: &mut Parser<'_>, xlist: bool) -> Res {
        let mut toks = p.all()?;
        if toks.first().is_some_and(|t| t.kind == TokKind::List) {
            // selection options, e.g. (SPECIAL-USE)
            toks.remove(0);
        }
        let Some(pattern) = toks.get(1).map(|t| t.text()) else {
            return Err(bad("LIST needs reference and pattern"));
        };
        let mut status_items = Vec::new();
        if let (Some(ret), Some(items)) = (toks.get(2), toks.get(3))
            && ret.is_atom("RETURN")
            && items.kind == TokKind::List
        {
            let mut it = items.list.iter();
            while let Some(t) = it.next() {
                if t.is_atom("STATUS")
                    && let Some(next) = it.next()
                {
                    status_items = token_strings(&next.list);
                }
            }
        }
        let verb = if xlist { "XLIST" } else { "LIST" };

        let s = self.s.clone();
        let st = s.lock();
        for f in &st.folders {
            if !match_pattern(&pattern, &f.name) {
                continue;
            }
            let mut attrs: Vec<&str> = if xlist {
                xlist_attrs(f)
            } else {
                f.attrs.clone()
            };
            let prefix = format!("{}/", f.name);
            if st.folders.iter().any(|o| o.name.starts_with(&prefix)) {
                attrs.push(r"\HasChildren");
            } else {
                attrs.push(r"\HasNoChildren");
            }
            self.out(format!(
                r#"* {verb} ({}) "/" {}"#,
                attrs.join(" "),
                quote(&f.name)
            ));
            if !status_items.is_empty() && f.selectable() {
                let items = self.status_items(&st, f, &status_items);
                self.out(format!("* STATUS {} ({items})", quote(&f.name)));
            }
        }
        Ok(())
    }

    fn status(&mut self, p: &mut Parser<'_>) -> Res {
        let name = p.str()?;
        let items = match p.next() {
            Ok(t) if t.kind == TokKind::List => t,
            _ => return Err(bad("STATUS needs an item list")),
        };
        let s = self.s.clone();
        let st = s.lock();
        let Some(f) = st.folder(&name).filter(|f| f.selectable()) else {
            return Err(no(format!(
                "[NONEXISTENT] Unknown Mailbox: {name} (Failure)"
            )));
        };
        let line = self.status_items(&st, f, &token_strings(&items.list));
        self.out(format!("* STATUS {} ({line})", quote(&f.name)));
        Ok(())
    }

    fn status_items(&self, st: &State, f: &Folder, items: &[String]) -> String {
        let mut out = Vec::new();
        for it in items {
            match it.to_ascii_uppercase().as_str() {
                "MESSAGES" => out.push(format!("MESSAGES {}", f.uids.len())),
                "RECENT" => out.push("RECENT 0".to_owned()),
                "UIDNEXT" => out.push(format!("UIDNEXT {}", f.uid_next)),
                "UIDVALIDITY" => out.push(format!("UIDVALIDITY {}", f.uidv)),
                "UNSEEN" => {
                    let n = f
                        .uids
                        .iter()
                        .filter(|u| {
                            f.by_uid
                                .get(u)
                                .and_then(|id| st.msgs.get(id))
                                .is_some_and(|m| !m.has_flag(FLAG_SEEN))
                        })
                        .count();
                    out.push(format!("UNSEEN {n}"));
                }
                "HIGHESTMODSEQ" => out.push(format!("HIGHESTMODSEQ {}", f.modseq.max(1))),
                "MAILBOXID" if self.s.opts.object_id => {
                    out.push(format!("MAILBOXID ({})", f.id));
                }
                _ => {}
            }
        }
        out.join(" ")
    }

    fn select_folder(&mut self, p: &mut Parser<'_>, read_only: bool) -> Res {
        let name = p.str()?;
        if !p.done()
            && let Ok(t) = p.next()
            && t.kind == TokKind::List
            && t.list.iter().any(|o| o.is_atom("CONDSTORE"))
        {
            self.condstore = true;
        }
        self.sel = None;
        let s = self.s.clone();
        let st = s.lock();
        let Some(f) = st.folder(&name).filter(|f| f.selectable()) else {
            return Err(no(format!(
                "[NONEXISTENT] Unknown Mailbox: {name} (Failure)"
            )));
        };
        self.sel = Some(f.key);
        self.read_only = read_only;
        self.view = f.uids.clone();
        self.seen_mod = st.modseq;
        self.out(r"* FLAGS (\Answered \Flagged \Draft \Deleted \Seen $NotPhishing $Phishing)");
        self.out(r"* OK [PERMANENTFLAGS (\Answered \Flagged \Draft \Deleted \Seen $NotPhishing $Phishing \*)] Flags permitted.");
        self.out(format!("* OK [UIDVALIDITY {}] UIDs valid.", f.uidv));
        self.out(format!("* {} EXISTS", f.uids.len()));
        self.out("* 0 RECENT");
        self.out(format!("* OK [UIDNEXT {}] Predicted next UID.", f.uid_next));
        self.out(format!("* OK [HIGHESTMODSEQ {}]", f.modseq.max(1)));
        if self.s.opts.object_id {
            self.out(format!("* OK [MAILBOXID ({})]", f.id));
        }
        if read_only {
            self.out("* OK [READ-ONLY] read-only");
        }
        Ok(())
    }

    fn create(&mut self, p: &mut Parser<'_>) -> Res {
        let name = p.str()?;
        let name = name.strip_suffix('/').unwrap_or(&name);
        let mut st = self.s.lock();
        if st.folder_index(name).is_some() {
            return Err(no(format!(
                "[ALREADYEXISTS] Duplicate folder name {name} (Failure)"
            )));
        }
        if name.starts_with(GMAIL_ROOT) || name.starts_with('\\') || name.is_empty() {
            return Err(no(format!("[CANNOT] Invalid folder name {name} (Failure)")));
        }
        st.new_user_folder(name);
        st.sync();
        Ok(())
    }

    fn delete_folder(&mut self, p: &mut Parser<'_>) -> Res {
        let name = p.str()?;
        let s = self.s.clone();
        let mut st = s.lock();
        let Some(idx) = st.folder_index(&name) else {
            return Err(no(format!(
                "[NONEXISTENT] Unknown Mailbox: {name} (Failure)"
            )));
        };
        let f = st.folders.remove(idx);
        if f.system {
            st.folders.insert(idx, f);
            return Err(no(format!(
                "[CANNOT] System folder {name} cannot be deleted (Failure)"
            )));
        }
        let labelled: Vec<u64> = st
            .msgs
            .values()
            .filter(|m| m.has_label(&f.name))
            .map(|m| m.gm_msg_id)
            .collect();
        for id in labelled {
            if let Some(m) = st.msgs.get_mut(&id) {
                m.labels.remove(&f.name);
            }
            st.touch(id);
        }
        if self.sel == Some(f.key) {
            self.sel = None;
        }
        st.sync();
        Ok(())
    }

    fn rename(&mut self, p: &mut Parser<'_>) -> Res {
        let (Ok(from), Ok(to)) = (p.str(), p.str()) else {
            return Err(bad("RENAME needs two names"));
        };
        let mut st = self.s.lock();
        let Some(idx) = st.folder_index(&from) else {
            return Err(no(format!(
                "[NONEXISTENT] Unknown Mailbox: {from} (Failure)"
            )));
        };
        if st.folders.get(idx).is_some_and(|f| f.system) {
            return Err(no(format!(
                "[CANNOT] System folder {from} cannot be renamed (Failure)"
            )));
        }
        if st.folder_index(&to).is_some() {
            return Err(no(format!(
                "[ALREADYEXISTS] Duplicate folder name {to} (Failure)"
            )));
        }
        let labelled: Vec<u64> = st
            .msgs
            .values()
            .filter(|m| m.has_label(&from))
            .map(|m| m.gm_msg_id)
            .collect();
        for id in labelled {
            if let Some(m) = st.msgs.get_mut(&id) {
                m.labels.remove(&from);
                m.labels.insert(to.clone());
            }
            st.touch(id);
        }
        if let Some(f) = st.folders.get_mut(idx) {
            f.name.clone_from(&to);
            f.kind = Kind::Label(to);
        }
        st.sync();
        Ok(())
    }

    fn append(&mut self, p: &mut Parser<'_>) -> Res {
        let name = p.str()?;
        let mut flags = Vec::new();
        let mut date = Local::now().fixed_offset();
        let msg = loop {
            let t = p
                .next()
                .map_err(|_| bad("APPEND needs a message literal"))?;
            match t.kind {
                TokKind::List => flags = token_strings(&t.list),
                TokKind::String if p.done() => break t.s,
                TokKind::String => {
                    if let Some(d) = parse_internal_date(t.text().trim()) {
                        date = d;
                    }
                }
                TokKind::Atom => return Err(bad(format!("unexpected {}", go_quote(&t.text())))),
            }
        };
        let s = self.s.clone();
        let mut st = s.lock();
        let Some(idx) = st
            .folder_index(&name)
            .filter(|&i| st.folders.get(i).is_some_and(Folder::selectable))
        else {
            return Err(no("[TRYCREATE] Folder doesn't exist. (Failure)"));
        };
        let id = st.insert(idx, &msg, &flags, date);
        st.sync();
        self.push_updates_locked(&st);
        let (uidv, uid) = st.folders.get(idx).map_or((0, 0), |f| {
            (f.uidv, f.uid_of.get(&id).copied().unwrap_or(0))
        });
        let tag = self.tag.clone();
        self.out(format!("{tag} OK [APPENDUID {uidv} {uid}] (Success)"));
        Err(CmdError::Answered)
    }

    async fn idle(&mut self, r: &mut Reader, w: &mut Writer) -> Res {
        self.out("+ idling");
        self.flush(w).await;
        let mut line = Vec::new();
        let read_ok = {
            let read = r.read_until(b'\n', &mut line);
            tokio::pin!(read);
            let mut rx: Option<tokio::sync::watch::Receiver<()>> = None;
            loop {
                // Report what changed since the last command and start
                // watching under one lock: a change that landed between the
                // previous command and IDLE (or between two wake-ups) is
                // pushed now instead of being missed.
                {
                    let s = self.s.clone();
                    let st = s.lock();
                    self.push_updates_locked(&st);
                    match rx.as_mut() {
                        Some(rx) => rx.mark_unchanged(),
                        None => rx = Some(st.changed.subscribe()),
                    }
                }
                self.flush(w).await;
                let Some(watch) = rx.as_mut() else {
                    break false;
                };
                tokio::select! {
                    res = &mut read => break matches!(res, Ok(n) if n > 0),
                    changed = watch.changed() => {
                        if changed.is_err() {
                            break false;
                        }
                    }
                }
            }
        };
        let text = if read_ok {
            String::from_utf8_lossy(&line).into_owned()
        } else {
            String::new()
        };
        if text
            .trim_end_matches(['\r', '\n'])
            .eq_ignore_ascii_case("DONE")
        {
            Ok(())
        } else {
            Err(CmdError::Bye)
        }
    }

    /// Tells the client about expunges, new messages and flag changes in the
    /// selected folder since it last heard.
    pub(super) fn push_updates(&mut self) {
        if self.sel.is_none() {
            return;
        }
        let s = self.s.clone();
        let st = s.lock();
        self.push_updates_locked(&st);
    }

    pub(super) fn push_updates_locked(&mut self, st: &State) {
        let Some(f) = self.sel_folder(st) else {
            return;
        };
        for i in (0..self.view.len()).rev() {
            if self.view.get(i).is_some_and(|u| !f.by_uid.contains_key(u)) {
                self.out(format!("* {} EXPUNGE", i + 1));
                self.view.remove(i);
            }
        }
        let mut lines = Vec::new();
        for (i, uid) in self.view.iter().enumerate() {
            if let Some(m) = f.by_uid.get(uid).and_then(|id| st.msgs.get(id))
                && m.mod_seq > self.seen_mod
            {
                lines.push(format!("* {} FETCH ({})", i + 1, self.flag_items(f, m)));
            }
        }
        for l in lines {
            self.out(l);
        }
        let known = self.view.len();
        for &uid in &f.uids {
            if self.view.last().is_none_or(|&last| uid > last) {
                self.view.push(uid);
            }
        }
        if self.view.len() != known {
            self.out(format!("* {} EXISTS", self.view.len()));
        }
        self.seen_mod = st.modseq;
    }

    pub(super) fn sel_folder<'a>(&self, st: &'a State) -> Option<&'a Folder> {
        st.folder_by_key(self.sel?)
    }

    fn flag_items(&self, f: &Folder, m: &Msg) -> String {
        let mut items = format!(
            "UID {} FLAGS ({}) X-GM-LABELS ({})",
            f.uid_of.get(&m.gm_msg_id).copied().unwrap_or(0),
            self.flags_of(f, m).join(" "),
            label_list(m)
        );
        if self.condstore {
            items.push_str(&format!(" MODSEQ ({})", m.mod_seq));
        }
        items
    }

    /// FETCH FLAGS of m as seen from the selected folder f (Options.hide_draft_flag).
    pub(super) fn flags_of(&self, f: &Folder, m: &Msg) -> Vec<String> {
        let mut flags = m.flags();
        if self.s.opts.hide_draft_flag && f.name != DRAFTS {
            flags.retain(|fl| fl != FLAG_DRAFT);
        }
        flags
    }
}

pub(super) fn label_list(m: &Msg) -> String {
    m.labels()
        .iter()
        .map(|l| quote(l))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Splits at the first space, like Go's strings.Cut.
fn cut(s: &[u8]) -> (&[u8], &[u8]) {
    match s.iter().position(|&b| b == b' ') {
        Some(i) => (
            s.get(..i).unwrap_or_default(),
            s.get(i + 1..).unwrap_or_default(),
        ),
        None => (s, &[]),
    }
}

fn parse_xoauth2(s: &str) -> (&str, &str) {
    let (mut user, mut token) = ("", "");
    for field in s.split('\x01') {
        let (k, v) = field.split_once('=').unwrap_or((field, ""));
        match k {
            "user" => user = v,
            "auth" => token = v.strip_prefix("Bearer ").unwrap_or(v),
            _ => {}
        }
    }
    (user, token)
}

/// Parses an APPEND date-time ("02-Jan-2006 15:04:05 -0700").
fn parse_internal_date(s: &str) -> Option<DateTime<chrono::FixedOffset>> {
    // The day has two digits, as Go's layout requires.
    if s.as_bytes().get(2) != Some(&b'-') {
        return None;
    }
    DateTime::parse_from_str(s, "%d-%b-%Y %H:%M:%S %z").ok()
}

/// The pre-SPECIAL-USE names Gmail's XLIST uses.
fn xlist_attrs(f: &Folder) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = f
        .attrs
        .iter()
        .map(|&a| match a {
            r"\All" => r"\AllMail",
            r"\Junk" => r"\Spam",
            r"\Flagged" => r"\Starred",
            a => a,
        })
        .collect();
    if f.name == INBOX {
        out.push(r"\Inbox");
    }
    out
}

fn match_pattern(pattern: &str, name: &str) -> bool {
    if pattern.eq_ignore_ascii_case(INBOX) {
        return name == INBOX;
    }
    fn m(p: &[u8], n: &[u8]) -> bool {
        let Some((&c, rest)) = p.split_first() else {
            return n.is_empty();
        };
        match c {
            b'*' => (0..=n.len()).any(|i| m(rest, n.get(i..).unwrap_or_default())),
            b'%' => {
                for i in 0..=n.len() {
                    if m(rest, n.get(i..).unwrap_or_default()) {
                        return true;
                    }
                    if n.get(i) == Some(&b'/') {
                        return false;
                    }
                }
                false
            }
            _ => n.first() == Some(&c) && m(rest, n.get(1..).unwrap_or_default()),
        }
    }
    m(pattern.as_bytes(), name.as_bytes())
}

use std::collections::HashMap;

use super::client::{Arg, Client, Error};
use super::fetch::{Message, parse_fetch};
use super::uidset::{UidSet, parse_uid_set};
use super::utf7::decode_mailbox;
use super::wire::{Kind, Response, Value};

/// The selected mailbox as SELECT reported it, kept current by the responses of
/// later commands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    pub name: String,
    pub read_only: bool,
    pub exists: u32,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub highest_mod_seq: u64,
    pub no_mod_seq: bool,
    pub permanent_flags: Vec<String>,
    /// The OBJECTID MAILBOXID, when the server has OBJECTID.
    pub mailbox_id: String,
    /// UIDs from VANISHED (EARLIER) of a QRESYNC SELECT. Removals seen later
    /// are not tracked here.
    pub vanished: UidSet,
    /// The FETCH responses SELECT (QRESYNC) returned.
    pub changed: Vec<Message>,
}

impl Mailbox {
    pub(super) fn track(&mut self, r: &Response) {
        match r.typ.as_str() {
            "EXISTS" => self.exists = r.num,
            "EXPUNGE" => self.exists = self.exists.saturating_sub(1),
            "OK" => match r.code.as_str() {
                "UIDNEXT" => self.uid_next = num_arg32(&r.code_args),
                "HIGHESTMODSEQ" => self.highest_mod_seq = num_arg(&r.code_args),
                _ => {}
            },
            _ => {}
        }
    }
}

/// The parameters of SELECT (QRESYNC (uidvalidity modseq)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QResync {
    pub uid_validity: u32,
    pub mod_seq: u64,
}

/// Configure [`Client::select`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectOptions {
    /// EXAMINE.
    pub read_only: bool,
    pub cond_store: bool,
    /// Requires ENABLE QRESYNC first.
    pub qresync: Option<QResync>,
}

/// One LIST response, with STATUS when LIST-STATUS was used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListEntry {
    /// Decoded from modified UTF-7.
    pub name: String,
    pub delimiter: String,
    /// As sent, e.g. \HasNoChildren, \Sent, \Noselect.
    pub attrs: Vec<String>,
    pub status: Option<Status>,
}

impl ListEntry {
    /// Reports an attribute case-insensitively.
    pub fn has_attr(&self, a: &str) -> bool {
        self.attrs.iter().any(|x| x.eq_ignore_ascii_case(a))
    }
}

/// A STATUS response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub messages: u32,
    pub uid_next: u32,
    pub uid_validity: u32,
    pub unseen: u32,
    pub highest_mod_seq: u64,
    pub mailbox_id: String,
    pub has_mod_seq: bool,
}

impl Client {
    /// Selects a mailbox. With `qresync` the server reports expunged UIDs in
    /// [`Mailbox::vanished`] and changed messages in [`Mailbox::changed`]. The
    /// client keeps tracking the mailbox in [`Client::selected`] (without
    /// `vanished` and `changed`).
    pub async fn select(&mut self, name: &str, opts: SelectOptions) -> Result<Mailbox, Error> {
        let cmd = if opts.read_only { "EXAMINE" } else { "SELECT" };
        let mut args = vec![Arg::mailbox(name)];
        if let Some(q) = opts.qresync {
            args.push(Arg::List(vec![
                Arg::atom("QRESYNC"),
                Arg::List(vec![Arg::from(q.uid_validity), Arg::from(q.mod_seq)]),
            ]));
        } else if opts.cond_store {
            args.push(Arg::List(vec![Arg::atom("CONDSTORE")]));
        }
        let mut mb = Mailbox {
            name: name.to_owned(),
            read_only: opts.read_only,
            ..Mailbox::default()
        };
        self.selected = None;
        let resp = self
            .execute(
                cmd,
                Some(&mut |r: &Response| match r.typ.as_str() {
                    "EXISTS" => mb.exists = r.num,
                    "VANISHED" => {
                        if let Some(set) = parse_vanished(r) {
                            mb.vanished.extend(set.iter());
                        }
                    }
                    "FETCH" => {
                        if let Ok(m) = parse_fetch(r) {
                            mb.changed.push(m);
                        }
                    }
                    "OK" => match r.code.as_str() {
                        "UIDVALIDITY" => mb.uid_validity = num_arg32(&r.code_args),
                        "UIDNEXT" => mb.uid_next = num_arg32(&r.code_args),
                        "HIGHESTMODSEQ" => mb.highest_mod_seq = num_arg(&r.code_args),
                        "NOMODSEQ" => mb.no_mod_seq = true,
                        "MAILBOXID" => {
                            if let Some(first) = r
                                .code_args
                                .first()
                                .filter(|v| v.kind == Kind::List)
                                .and_then(|v| v.list.first())
                            {
                                mb.mailbox_id = first.string();
                            }
                        }
                        "PERMANENTFLAGS" => {
                            if let Some(v) = r.code_args.first() {
                                mb.permanent_flags = flag_list(v);
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }),
                &args,
            )
            .await?;
        if resp.code == "READ-ONLY" {
            mb.read_only = true;
        }
        self.selected = Some(mb.clone_header());
        Ok(mb)
    }

    /// The selected mailbox, or `None`.
    pub fn selected(&self) -> Option<&Mailbox> {
        self.selected.as_ref()
    }

    /// Leaves the selected mailbox without expunging (UNSELECT, else CLOSE).
    pub async fn unselect(&mut self) -> Result<(), Error> {
        if self.selected.is_none() {
            return Ok(());
        }
        let cmd = if self.has("UNSELECT") {
            "UNSELECT"
        } else {
            "CLOSE"
        };
        let res = self.execute(cmd, None, &[]).await;
        self.selected = None;
        res.map(drop)
    }

    /// The STATUS items the gateway asks for; HIGHESTMODSEQ only with
    /// CONDSTORE, MAILBOXID only with OBJECTID.
    pub fn status_items(&self) -> Vec<Arg> {
        let mut items = vec![
            Arg::atom("MESSAGES"),
            Arg::atom("UIDNEXT"),
            Arg::atom("UIDVALIDITY"),
            Arg::atom("UNSEEN"),
        ];
        if self.has("CONDSTORE") {
            items.push(Arg::atom("HIGHESTMODSEQ"));
        }
        if self.has("OBJECTID") {
            items.push(Arg::atom("MAILBOXID"));
        }
        items
    }

    /// Lists every mailbox. With LIST-STATUS it also returns each mailbox's
    /// status in one round trip; SPECIAL-USE attributes are requested when
    /// supported.
    pub async fn list(&mut self, with_status: bool) -> Result<Vec<ListEntry>, Error> {
        let mut ret = Vec::new();
        if self.has("SPECIAL-USE") {
            ret.push(Arg::atom("SPECIAL-USE"));
        }
        if with_status && self.has("LIST-STATUS") {
            ret.push(Arg::atom("STATUS"));
            ret.push(Arg::List(self.status_items()));
        }
        let mut args = vec![Arg::from(""), Arg::from("*")];
        if !ret.is_empty() {
            args.push(Arg::atom("RETURN"));
            args.push(Arg::List(ret));
        }
        let mut out: Vec<ListEntry> = Vec::new();
        let mut by_name: HashMap<String, usize> = HashMap::new();
        self.execute(
            "LIST",
            Some(&mut |r: &Response| match r.typ.as_str() {
                "LIST" => {
                    if let Some(e) = parse_list(r) {
                        by_name.insert(e.name.clone(), out.len());
                        out.push(e);
                    }
                }
                "STATUS" => {
                    if let Some((name, st)) = parse_status(r)
                        && let Some(e) = by_name.get(&name).and_then(|&i| out.get_mut(i))
                    {
                        e.status = Some(st);
                    }
                }
                _ => {}
            }),
            &args,
        )
        .await?;
        Ok(out)
    }

    /// Asks for one mailbox's status.
    pub async fn status(&mut self, name: &str) -> Result<Status, Error> {
        let mut st = None;
        let items = Arg::List(self.status_items());
        self.execute(
            "STATUS",
            Some(&mut |r: &Response| {
                if r.typ == "STATUS"
                    && let Some((_, s)) = parse_status(r)
                {
                    st = Some(s);
                }
            }),
            &[Arg::mailbox(name), items],
        )
        .await?;
        Ok(st.unwrap_or_default())
    }

    /// Creates a mailbox.
    pub async fn create(&mut self, name: &str) -> Result<(), Error> {
        self.execute("CREATE", None, &[Arg::mailbox(name)])
            .await
            .map(drop)
    }

    /// Renames a mailbox.
    pub async fn rename(&mut self, from: &str, to: &str) -> Result<(), Error> {
        self.execute("RENAME", None, &[Arg::mailbox(from), Arg::mailbox(to)])
            .await
            .map(drop)
    }

    /// Deletes a mailbox.
    pub async fn delete(&mut self, name: &str) -> Result<(), Error> {
        self.execute("DELETE", None, &[Arg::mailbox(name)])
            .await
            .map(drop)
    }

    /// Subscribes to a mailbox; errors are ignored by most callers.
    pub async fn subscribe(&mut self, name: &str) -> Result<(), Error> {
        self.execute("SUBSCRIBE", None, &[Arg::mailbox(name)])
            .await
            .map(drop)
    }
}

impl Mailbox {
    /// A copy without the SELECT-time `vanished` and `changed` lists.
    fn clone_header(&self) -> Self {
        Self {
            name: self.name.clone(),
            read_only: self.read_only,
            exists: self.exists,
            uid_validity: self.uid_validity,
            uid_next: self.uid_next,
            highest_mod_seq: self.highest_mod_seq,
            no_mod_seq: self.no_mod_seq,
            permanent_flags: self.permanent_flags.clone(),
            mailbox_id: self.mailbox_id.clone(),
            vanished: UidSet::default(),
            changed: Vec::new(),
        }
    }
}

pub(super) fn parse_vanished(r: &Response) -> Option<UidSet> {
    let mut f = r.fields.as_slice();
    if let Some((first, rest)) = f.split_first()
        && first.kind == Kind::List
    {
        f = rest; // (EARLIER)
    }
    parse_uid_set(&f.first()?.string()).ok()
}

pub(super) fn num_arg(args: &[Value]) -> u64 {
    args.first().map_or(0, |v| v.num)
}

pub(super) fn num_arg32(args: &[Value]) -> u32 {
    u32::try_from(num_arg(args)).unwrap_or_default()
}

pub(super) fn flag_list(v: &Value) -> Vec<String> {
    v.list.iter().map(Value::string).collect()
}

fn parse_list(r: &Response) -> Option<ListEntry> {
    let [attrs, delim, name, ..] = r.fields.as_slice() else {
        return None;
    };
    if attrs.kind != Kind::List {
        return None;
    }
    Some(ListEntry {
        name: decode_mailbox(&name.string()),
        delimiter: delim.string(),
        attrs: flag_list(attrs),
        status: None,
    })
}

/// Reads a STATUS response (also delivered by NOTIFY): the decoded mailbox name
/// and its status.
pub fn parse_status(r: &Response) -> Option<(String, Status)> {
    let [name, items, ..] = r.fields.as_slice() else {
        return None;
    };
    if items.kind != Kind::List {
        return None;
    }
    let mut st = Status::default();
    for [key, v] in items.list.as_chunks::<2>().0 {
        let n32 = u32::try_from(v.num).unwrap_or_default();
        match key.string().to_ascii_uppercase().as_str() {
            "MESSAGES" => st.messages = n32,
            "UIDNEXT" => st.uid_next = n32,
            "UIDVALIDITY" => st.uid_validity = n32,
            "UNSEEN" => st.unseen = n32,
            "HIGHESTMODSEQ" => {
                st.highest_mod_seq = v.num;
                st.has_mod_seq = true;
            }
            "MAILBOXID" => {
                if v.kind == Kind::List
                    && let Some(first) = v.list.first()
                {
                    st.mailbox_id = first.string();
                }
            }
            _ => {}
        }
    }
    Some((decode_mailbox(&name.string()), st))
}

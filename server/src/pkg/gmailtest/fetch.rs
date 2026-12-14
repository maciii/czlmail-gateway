use std::collections::HashSet;

use super::go_quote;
use super::header::{Header, read_header};
use super::parse::{Parser, TokKind, find, nstring, parse_num_set};
use super::session::{CmdError, Res, Session, Target, bad, label_list};
use super::store::{FLAG_SEEN, Folder, Msg, State};

impl Session {
    /// Resolves a sequence or UID set against the client's view.
    pub(super) fn targets_locked(
        &self,
        st: &State,
        set: &str,
        uid: bool,
    ) -> Result<Vec<Target>, CmdError> {
        let ns = parse_num_set(set)?;
        let Some(f) = self.sel_folder(st) else {
            return Ok(Vec::new());
        };
        let max_uid = f.max_uid();
        let n = u32::try_from(self.view.len()).unwrap_or(u32::MAX);
        let mut out = Vec::new();
        for (i, &u) in self.view.iter().enumerate() {
            let Some(&id) = f.by_uid.get(&u) else {
                continue;
            };
            let seq = u32::try_from(i + 1).unwrap_or(u32::MAX);
            if (uid && ns.contains(u, max_uid)) || (!uid && ns.contains(seq, n)) {
                out.push(Target {
                    seq: i + 1,
                    uid: u,
                    id,
                });
            }
        }
        Ok(out)
    }

    pub(super) fn fetch(&mut self, p: &mut Parser<'_>, uid: bool) -> Res {
        let set = p.str()?;
        let items_tok = p.next()?;
        let items = if items_tok.kind == TokKind::List {
            items_tok.list
        } else {
            vec![items_tok]
        };
        let mut names: Vec<String> = Vec::new();
        for it in &items {
            let text = it.text();
            match text.to_ascii_uppercase().as_str() {
                "FAST" => names.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE"].map(String::from)),
                "ALL" => names
                    .extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"].map(String::from)),
                _ => names.push(text),
            }
        }
        let mut changed_since = 0u64;
        if !p.done() {
            let mods = p.next().map_err(|_| bad("bad FETCH modifiers"))?;
            let (Some(key), Some(val), 2) = (mods.list.first(), mods.list.get(1), mods.list.len())
            else {
                return Err(bad("bad FETCH modifiers"));
            };
            if mods.kind != TokKind::List || !key.is_atom("CHANGEDSINCE") {
                return Err(bad("bad FETCH modifiers"));
            }
            changed_since = parse_u64(&val.text()).ok_or_else(|| bad("bad CHANGEDSINCE"))?;
            self.condstore = true;
        }
        if uid && !names.iter().any(|n| n.eq_ignore_ascii_case("UID")) {
            names.insert(0, "UID".to_owned());
        }
        if changed_since > 0 && !names.iter().any(|n| n.eq_ignore_ascii_case("MODSEQ")) {
            names.push("MODSEQ".to_owned());
        }

        let s = self.s.clone();
        let mut st = s.lock();
        if uid && !self.s.opts.lazy_exists {
            self.push_updates_locked(&st);
        }
        let targets = self.targets_locked(&st, &set, uid)?;
        let mut seen = false;
        for tg in targets {
            let Some(f) = self.sel_folder(&st) else {
                break;
            };
            let Some(m) = st.msgs.get(&tg.id) else {
                continue;
            };
            if changed_since > 0 && m.mod_seq <= changed_since {
                continue;
            }
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut set_seen = false;
            for n in &names {
                let (item, marks) = self.fetch_item(n, tg, f, m)?;
                parts.push(item);
                set_seen |= marks;
            }
            if set_seen && !self.read_only && !m.has_flag(FLAG_SEEN) {
                if let Some(m) = st.msgs.get_mut(&tg.id) {
                    m.flags.insert(FLAG_SEEN.to_owned());
                }
                st.touch(tg.id);
                seen = true;
                if let (Some(f), Some(m)) = (self.sel_folder(&st), st.msgs.get(&tg.id)) {
                    parts.push(format!("FLAGS ({})", self.flags_of(f, m).join(" ")).into_bytes());
                }
            }
            let mut line = format!("* {} FETCH (", tg.seq).into_bytes();
            line.extend_from_slice(&parts.join(&b' '));
            line.push(b')');
            self.out(line);
        }
        if seen {
            st.sync();
            self.seen_mod = st.modseq;
        }
        Ok(())
    }

    /// Renders one FETCH item; the flag is true for non-PEEK body fetches.
    fn fetch_item(
        &self,
        name: &str,
        tg: Target,
        f: &Folder,
        m: &Msg,
    ) -> Result<(Vec<u8>, bool), CmdError> {
        let up = name.to_ascii_uppercase();
        let text = |s: String| Ok((s.into_bytes(), false));
        match up.as_str() {
            "UID" => return text(format!("UID {}", tg.uid)),
            "FLAGS" => return text(format!("FLAGS ({})", self.flags_of(f, m).join(" "))),
            "INTERNALDATE" => {
                return text(format!(
                    r#"INTERNALDATE "{}""#,
                    m.internal_date.format("%d-%b-%Y %H:%M:%S %z")
                ));
            }
            "RFC822.SIZE" => return text(format!("RFC822.SIZE {}", m.raw.len())),
            "MODSEQ" => return text(format!("MODSEQ ({})", m.mod_seq)),
            "X-GM-MSGID" => return text(format!("X-GM-MSGID {}", m.gm_msg_id)),
            "X-GM-THRID" => return text(format!("X-GM-THRID {}", m.gm_thr_id)),
            "X-GM-LABELS" => return text(format!("X-GM-LABELS ({})", label_list(m))),
            "EMAILID" | "THREADID" => {
                if !self.s.opts.object_id {
                    return Err(bad(format!("unknown fetch item {name}")));
                }
                if up == "EMAILID" {
                    return text(format!("EMAILID (M{:x})", m.gm_msg_id));
                }
                return text(format!("THREADID (T{:x})", m.gm_thr_id));
            }
            "ENVELOPE" => return text(format!("ENVELOPE {}", envelope(&m.raw))),
            "RFC822" => return Ok((literal_item("RFC822", &m.raw), true)),
            "RFC822.HEADER" => {
                let (h, _) = split_message(&m.raw);
                return Ok((literal_item("RFC822.HEADER", h), false));
            }
            "RFC822.TEXT" => {
                let (_, b) = split_message(&m.raw);
                return Ok((literal_item("RFC822.TEXT", b), true));
            }
            _ => {}
        }
        let Some(sec) = parse_section(name) else {
            return Err(bad(format!("unsupported fetch item {name}")));
        };
        let data = section_data(&m.raw, sec.section)?;
        let mut label = format!(
            "{}[{}]",
            sec.kind.strip_suffix(".PEEK").unwrap_or(&sec.kind),
            sec.section
        );
        let mut data: &[u8] = &data;
        if let Some((start_digits, len)) = sec.partial {
            let start = start_digits
                .parse::<usize>()
                .unwrap_or(usize::MAX)
                .min(data.len());
            data = data.get(start..).unwrap_or_default();
            if let Some(n) = len {
                let n = n.parse::<usize>().unwrap_or(usize::MAX).min(data.len());
                data = data.get(..n).unwrap_or_default();
            }
            label.push_str(&format!("<{start_digits}>"));
        }
        Ok((literal_item(&label, data), !sec.kind.ends_with(".PEEK")))
    }
}

pub(super) fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// A `BODY[section]<partial>` item.
struct Section<'a> {
    /// Upper-case BODY, BODY.PEEK, BINARY or BINARY.PEEK.
    kind: String,
    section: &'a str,
    /// The start digits and optional length digits of `<start.len>`.
    partial: Option<(&'a str, Option<&'a str>)>,
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_section(name: &str) -> Option<Section<'_>> {
    let (kind, rest) = name.split_once('[')?;
    let kind = kind.to_ascii_uppercase();
    if !matches!(
        kind.as_str(),
        "BODY" | "BODY.PEEK" | "BINARY" | "BINARY.PEEK"
    ) {
        return None;
    }
    let (section, after) = rest.split_once(']')?;
    if after.is_empty() {
        return Some(Section {
            kind,
            section,
            partial: None,
        });
    }
    let inner = after.strip_prefix('<')?.strip_suffix('>')?;
    let partial = match inner.split_once('.') {
        Some((a, b)) if all_digits(a) && all_digits(b) => (a, Some(b)),
        None if all_digits(inner) => (inner, None),
        _ => return None,
    };
    Some(Section {
        kind,
        section,
        partial: Some(partial),
    })
}

fn literal_item(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!("{name} {{{}}}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out
}

pub(super) fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    for sep in [&b"\r\n\r\n"[..], b"\n\n"] {
        if let Some(i) = find(raw, sep) {
            let at = i + sep.len();
            return (
                raw.get(..at).unwrap_or_default(),
                raw.get(at..).unwrap_or_default(),
            );
        }
    }
    (raw, &[])
}

fn section_data(raw: &[u8], section: &str) -> Result<Vec<u8>, CmdError> {
    let (header, body) = split_message(raw);
    let up = section.trim().to_uppercase();
    match up.as_str() {
        "" => return Ok(raw.to_vec()),
        "HEADER" => return Ok(header.to_vec()),
        "TEXT" | "1" => return Ok(body.to_vec()),
        _ => {}
    }
    if !up.starts_with("HEADER.FIELDS") {
        return Err(bad(format!(
            "unsupported body section {}",
            go_quote(section)
        )));
    }
    let not = up.starts_with("HEADER.FIELDS.NOT");
    let (Some(open), Some(close)) = (up.find('('), up.rfind(')')) else {
        return Err(bad("bad HEADER.FIELDS"));
    };
    if close < open {
        return Err(bad("bad HEADER.FIELDS"));
    }
    let want: HashSet<&str> = up
        .get(open + 1..close)
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(|f| f.trim_matches('"'))
        .collect();
    let mut out = Vec::new();
    for field in header_fields(header) {
        let name = field.split(|&b| b == b':').next().unwrap_or_default();
        let name = String::from_utf8_lossy(name).trim().to_uppercase();
        if want.contains(name.as_str()) != not {
            out.extend_from_slice(&field);
        }
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Splits a header block into fields, keeping folded lines with their field.
fn header_fields(header: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for line in header.split_inclusive(|&b| b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if matches!(line.first(), Some(b' ' | b'\t'))
            && let Some(last) = out.last_mut()
        {
            last.extend_from_slice(line);
            continue;
        }
        out.push(line.to_vec());
    }
    out
}

fn envelope(raw: &[u8]) -> String {
    let Some(h) = read_header(raw) else {
        return "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)".to_owned();
    };
    let from = addr_list(&h, "From");
    let mut sender = addr_list(&h, "Sender");
    let mut reply_to = addr_list(&h, "Reply-To");
    if sender == "NIL" {
        sender.clone_from(&from);
    }
    if reply_to == "NIL" {
        reply_to.clone_from(&from);
    }
    format!(
        "({} {} {} {} {} {} {} {} {} {})",
        nstring(h.get("Date")),
        nstring(h.get("Subject")),
        from,
        sender,
        reply_to,
        addr_list(&h, "To"),
        addr_list(&h, "Cc"),
        addr_list(&h, "Bcc"),
        nstring(h.get("In-Reply-To")),
        nstring(h.get("Message-Id")),
    )
}

fn addr_list(h: &Header, key: &str) -> String {
    let Some(list) = h.address_list(key) else {
        return "NIL".to_owned();
    };
    let mut b = String::from("(");
    for (name, addr) in list {
        let (local, host) = addr.split_once('@').unwrap_or((&addr, ""));
        b.push_str(&format!(
            "({} NIL {} {})",
            nstring(&name),
            nstring(local),
            nstring(host)
        ));
    }
    b.push(')');
    b
}

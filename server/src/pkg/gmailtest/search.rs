use chrono::{NaiveDate, Utc};

use super::fetch::parse_u64;
use super::go_quote;
use super::header::read_header;
use super::parse::{Parser, TokKind, Token, parse_num_set};
use super::session::{CmdError, Res, Session, Target, bad};
use super::store::{
    FLAG_DRAFT, FLAG_FLAGGED, FLAG_SEEN, LABEL_IMPORTANT, LABEL_INBOX, LABEL_SENT, LABEL_SPAM,
    LABEL_TRASH, Msg, State, canonical_label,
};

type Criterion = Box<dyn Fn(&Target, &Msg) -> bool>;

impl Session {
    pub(super) fn search(&mut self, p: &mut Parser<'_>, uid: bool) -> Res {
        let mut toks = p.all()?;
        if toks.len() >= 2 && toks.first().is_some_and(|t| t.is_atom("CHARSET")) {
            toks.drain(..2);
        }
        let s = self.s.clone();
        let st = s.lock();
        if uid {
            self.push_updates_locked(&st);
        }
        let mut uses_mod_seq = false;
        let crit = self.parse_criteria(&st, &toks, &mut uses_mod_seq)?;
        let all = self.targets_locked(&st, "1:*", false)?;
        let mut hits = Vec::new();
        let mut highest = 0u64;
        for tg in &all {
            let Some(m) = st.msgs.get(&tg.id) else {
                continue;
            };
            if !crit(tg, m) {
                continue;
            }
            hits.push(if uid {
                tg.uid.to_string()
            } else {
                tg.seq.to_string()
            });
            highest = highest.max(m.mod_seq);
        }
        let mut line = "* SEARCH".to_owned();
        if !hits.is_empty() {
            line.push(' ');
            line.push_str(&hits.join(" "));
            if uses_mod_seq {
                line.push_str(&format!(" (MODSEQ {highest})"));
            }
        }
        self.out(line);
        Ok(())
    }

    /// Parses search keys until toks run out, ANDing them.
    fn parse_criteria(
        &mut self,
        st: &State,
        mut toks: &[Token],
        uses_mod_seq: &mut bool,
    ) -> Result<Criterion, CmdError> {
        let mut crits = Vec::new();
        while !toks.is_empty() {
            let (c, rest) = self.parse_key(st, toks, uses_mod_seq)?;
            crits.push(c);
            toks = rest;
        }
        Ok(and_all(crits))
    }

    fn parse_key<'t>(
        &mut self,
        st: &State,
        toks: &'t [Token],
        uses_mod_seq: &mut bool,
    ) -> Result<(Criterion, &'t [Token]), CmdError> {
        let Some((t, mut toks)) = toks.split_first() else {
            return Err(bad("missing search key"));
        };
        if t.kind == TokKind::List {
            let c = self.parse_criteria(st, &t.list, uses_mod_seq)?;
            return Ok((c, toks));
        }
        let mut arg = || -> Result<String, CmdError> {
            let Some((a, rest)) = toks.split_first() else {
                return Err(bad(format!("search key {} needs an argument", t.text())));
            };
            toks = rest;
            Ok(a.text())
        };
        let flag = |f: &str, want: bool| -> Criterion {
            let f = f.to_owned();
            Box::new(move |_, m| m.has_flag(&f) == want)
        };
        let key = t.text().to_ascii_uppercase();
        let c: Criterion = match key.as_str() {
            "ALL" => Box::new(|_, _| true),
            "SEEN" | "UNSEEN" => flag(FLAG_SEEN, key == "SEEN"),
            "FLAGGED" | "UNFLAGGED" => flag(FLAG_FLAGGED, key == "FLAGGED"),
            "DELETED" | "UNDELETED" => flag(r"\Deleted", key == "DELETED"),
            "DRAFT" | "UNDRAFT" => flag(FLAG_DRAFT, key == "DRAFT"),
            "ANSWERED" | "UNANSWERED" => flag(r"\Answered", key == "ANSWERED"),
            "KEYWORD" | "UNKEYWORD" => flag(&arg()?, key == "KEYWORD"),
            "NOT" => {
                if toks.is_empty() {
                    return Err(bad("NOT needs a key"));
                }
                let (c, rest) = self.parse_key(st, toks, uses_mod_seq)?;
                return Ok((Box::new(move |tg, m| !c(tg, m)), rest));
            }
            "OR" => {
                if toks.is_empty() {
                    return Err(bad("OR needs two keys"));
                }
                let (a, rest) = match self.parse_key(st, toks, uses_mod_seq) {
                    Ok((a, rest)) if !rest.is_empty() => (a, rest),
                    _ => return Err(bad("OR needs two keys")),
                };
                let (b, rest) = self.parse_key(st, rest, uses_mod_seq)?;
                return Ok((Box::new(move |tg, m| a(tg, m) || b(tg, m)), rest));
            }
            "UID" => {
                let ns = parse_num_set(&arg()?)?;
                let max_uid = self.sel_folder(st).map_or(0, |f| f.max_uid());
                Box::new(move |tg, _| ns.contains(tg.uid, max_uid))
            }
            "MODSEQ" => {
                let n = parse_u64(&arg()?).ok_or_else(|| bad("bad MODSEQ"))?;
                *uses_mod_seq = true;
                self.condstore = true;
                Box::new(move |_, m| m.mod_seq >= n)
            }
            "SUBJECT" | "FROM" | "TO" | "CC" | "BCC" => header_contains(key.clone(), arg()?),
            "HEADER" => {
                let name = arg()?;
                header_contains(name, arg()?)
            }
            "BODY" | "TEXT" => {
                let s = arg()?;
                Box::new(move |_, m| contains_fold(&m.raw, &s))
            }
            "SINCE" | "BEFORE" | "ON" => {
                let s = arg()?;
                let d = NaiveDate::parse_from_str(&s, "%d-%b-%Y")
                    .map_err(|_| bad(format!("bad date {}", go_quote(&s))))?;
                let k = key.clone();
                Box::new(move |_, m| {
                    let day = m.internal_date.with_timezone(&Utc).date_naive();
                    match k.as_str() {
                        "SINCE" => day >= d,
                        "BEFORE" => day < d,
                        _ => day == d,
                    }
                })
            }
            "X-GM-MSGID" | "X-GM-THRID" => {
                let n = parse_u64(&arg()?).ok_or_else(|| bad(format!("bad {key}")))?;
                if key == "X-GM-MSGID" {
                    Box::new(move |_, m| m.gm_msg_id == n)
                } else {
                    Box::new(move |_, m| m.gm_thr_id == n)
                }
            }
            "X-GM-LABELS" => {
                let l = canonical_label(&arg()?);
                Box::new(move |_, m| m.labels().contains(&l))
            }
            "X-GM-RAW" => gm_raw(&arg()?),
            _ => {
                // a bare sequence set
                let Ok(ns) = parse_num_set(&t.text()) else {
                    return Err(bad(format!("unsupported search key {}", t.text())));
                };
                let n = u32::try_from(self.view.len()).unwrap_or(u32::MAX);
                Box::new(move |tg, _| ns.contains(u32::try_from(tg.seq).unwrap_or(u32::MAX), n))
            }
        };
        Ok((c, toks))
    }
}

fn and_all(crits: Vec<Criterion>) -> Criterion {
    Box::new(move |tg, m| crits.iter().all(|c| c(tg, m)))
}

fn header_contains(name: String, s: String) -> Criterion {
    let s = s.to_lowercase();
    Box::new(move |_, m| {
        let Some(h) = read_header(&m.raw) else {
            return false;
        };
        let v = h.get(&name);
        if s.is_empty() {
            return !v.is_empty();
        }
        v.to_lowercase().contains(&s)
    })
}

fn contains_fold(b: &[u8], s: &str) -> bool {
    let needle = s.as_bytes().to_ascii_lowercase();
    if needle.is_empty() {
        return true;
    }
    b.to_ascii_lowercase()
        .windows(needle.len())
        .any(|w| w == needle)
}

/// A small part of Gmail search syntax: space-separated terms, all of which
/// must match; "-" negates. Keys: from: to: cc: subject: label: in: is:
/// has:attachment rfc822msgid:; a bare word matches subject or body.
fn gm_raw(q: &str) -> Criterion {
    let mut crits = Vec::new();
    for term in split_terms(q) {
        let (neg, term) = match term.strip_prefix('-') {
            Some(t) => (true, t.to_owned()),
            None => (false, term),
        };
        let c = gm_term(term);
        crits.push(if neg {
            Box::new(move |tg: &Target, m: &Msg| !c(tg, m))
        } else {
            c
        });
    }
    and_all(crits)
}

fn split_terms(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for r in q.chars() {
        match r {
            '"' => in_quote = !in_quote,
            ' ' if !in_quote => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(r),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn gm_term(term: String) -> Criterion {
    let Some((key, val)) = term.split_once(':') else {
        return Box::new(move |_, m| contains_fold(&m.raw, &term));
    };
    let val = val.to_lowercase();
    match key.to_lowercase().as_str() {
        "from" | "to" | "cc" | "subject" => header_contains(key.to_owned(), val),
        "rfc822msgid" => Box::new(move |_, m| {
            m.msg_id.to_lowercase().trim_matches(['<', '>']) == val.trim_matches(['<', '>'])
        }),
        "label" | "in" => Box::new(move |_, m| has_gmail_label(m, &val)),
        "is" => Box::new(move |_, m| match val.as_str() {
            "unread" => !m.has_flag(FLAG_SEEN),
            "read" => m.has_flag(FLAG_SEEN),
            "starred" => m.has_flag(FLAG_FLAGGED),
            "important" => m.has_label(LABEL_IMPORTANT),
            _ => false,
        }),
        "has" => Box::new(move |_, m| {
            val == "attachment" && contains_fold(&m.raw, "content-disposition: attachment")
        }),
        _ => Box::new(|_, _| false),
    }
}

/// Matches label:x / in:x. Gmail search writes spaces and slashes in label
/// names as "-".
fn has_gmail_label(m: &Msg, val: &str) -> bool {
    match val {
        "anywhere" => return true,
        "inbox" => return m.has_label(LABEL_INBOX),
        "sent" => return m.has_label(LABEL_SENT),
        "drafts" | "draft" => return m.has_flag(FLAG_DRAFT),
        "trash" => return m.has_label(LABEL_TRASH),
        "spam" => return m.has_label(LABEL_SPAM),
        "starred" => return m.has_flag(FLAG_FLAGGED),
        "important" => return m.has_label(LABEL_IMPORTANT),
        _ => {}
    }
    let norm = |s: &str| s.to_lowercase().replace([' ', '/'], "-");
    let want = norm(val);
    m.labels.iter().any(|l| norm(l) == want)
}

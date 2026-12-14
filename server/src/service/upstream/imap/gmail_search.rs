use super::gmail::Gmail;
use super::is_operational;
use super::write::{Refused, rejected};
use crate::pkg::imapc;
use crate::service::mailindex::IndexMailbox;
use crate::service::upstream::{Error, SearchFilter};

/// Translates a search filter to Gmail search syntax for X-GM-RAW. Every
/// condition is ANDed, as in a JMAP FilterCondition. It returns "" when the
/// filter has nothing for the server.
pub fn gmail_raw_query(f: &SearchFilter) -> String {
    raw_query(f).0
}

/// [`gmail_raw_query`] that also reports whether every condition could be
/// translated.
fn raw_query(f: &SearchFilter) -> (String, bool) {
    let mut ok = true;
    let mut parts: Vec<String> = Vec::new();
    let field = |parts: &mut Vec<String>, op: &str, v: &str| {
        let v = gm_sanitize(v);
        if !v.is_empty() {
            parts.push(format!("{op}:{}", gm_phrase(&v)));
        }
    };
    let words = |parts: &mut Vec<String>, v: &str| {
        let v = gm_sanitize(v);
        parts.extend(v.split_whitespace().map(str::to_owned));
    };
    words(&mut parts, &f.text);
    words(&mut parts, &f.body); // Gmail has no body: operator; plain words search the text
    field(&mut parts, "from", &f.from);
    field(&mut parts, "to", &f.to);
    field(&mut parts, "cc", &f.cc);
    field(&mut parts, "bcc", &f.bcc);
    field(&mut parts, "subject", &f.subject);
    if let Some(a) = f.after {
        parts.push(format!("after:{}", a.timestamp() - 1)); // after: is exclusive
    }
    if let Some(b) = f.before {
        parts.push(format!("before:{}", b.timestamp()));
    }
    if f.min_size > 0 {
        parts.push(format!("larger:{}", f.min_size - 1));
    }
    if f.max_size > 0 {
        parts.push(format!("smaller:{}", f.max_size));
    }
    match f.has_attachment {
        Some(true) => parts.push("has:attachment".into()),
        Some(false) => parts.push("-has:attachment".into()),
        None => {}
    }
    for h in &f.header {
        match h.as_slice() {
            [name, value] if name.eq_ignore_ascii_case("Message-ID") => {
                field(
                    &mut parts,
                    "rfc822msgid",
                    value.trim_matches(|c| c == '<' || c == '>'),
                );
            }
            _ => ok = false, // Gmail cannot search other headers
        }
    }
    (parts.join(" "), ok)
}

/// Drops characters that are Gmail search syntax, so a value cannot change
/// the query's structure.
fn gm_sanitize(v: &str) -> String {
    let v: String = v
        .chars()
        .map(|r| match r {
            '"' | '(' | ')' | '{' | '}' | '\r' | '\n' | '\t' => ' ',
            _ => r,
        })
        .collect();
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Quotes a value with spaces: from:"Ann Lee".
fn gm_phrase(v: &str) -> String {
    if v.contains([' ', ':']) || v.starts_with('-') {
        return format!("\"{v}\"");
    }
    v.to_owned()
}

impl Gmail {
    /// Runs X-GM-RAW in All Mail, Trash and Spam and returns the indexed
    /// emails that match; see `upstream::TextSearcher`.
    pub(super) async fn search_text_all(&self, f: &SearchFilter) -> Result<Vec<String>, Error> {
        let (q, ok) = raw_query(f);
        if !ok {
            return Err(rejected(
                "search",
                Refused("Gmail cannot search this header".into()),
            ));
        }
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT * FROM mailboxes WHERE \"virtual\" = ? AND no_select = ? ORDER BY sort_order",
        )
        .bind(false)
        .bind(false)
        .fetch_all(self.u.idx.db())
        .await?;
        let folders = rows
            .iter()
            .map(IndexMailbox::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let u = &self.u;
        let mut out: Vec<String> = Vec::new();
        with_conn!(u, c, {
            out.clear();
            for m in &folders {
                let sel = imapc::SelectOptions {
                    read_only: true,
                    ..imapc::SelectOptions::default()
                };
                if let Err(e) = c.select(&m.name, sel).await {
                    let e = Error::from(e);
                    if is_operational(&e) {
                        continue;
                    }
                    return Err(e);
                }
                let uids = c
                    .search_uids(&[imapc::Arg::atom("X-GM-RAW"), imapc::Arg::from(q.as_str())])
                    .await?;
                for chunk in uids.chunks(500) {
                    let sql = format!(
                        "SELECT email_id FROM memberships WHERE mailbox_id = ? AND uid IN ({})",
                        vec!["?"; chunk.len()].join(", ")
                    );
                    let mut query =
                        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql)).bind(&m.id);
                    for uid in chunk {
                        query = query.bind(i64::from(*uid));
                    }
                    out.extend(query.fetch_all(u.idx.db()).await?);
                }
            }
            Ok(())
        })?;
        Ok(out)
    }
}

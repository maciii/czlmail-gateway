use super::Upstream;
use crate::pkg::imapc::{self, Arg};
use crate::service::upstream::{Error, SearchQuery};

impl Upstream {
    /// Runs UID SEARCH in one folder and maps the UIDs to email ids. It does
    /// not take the op lock: a search never waits for a sync round.
    pub(super) async fn search_folder(
        &self,
        mailbox_id: &str,
        q: &SearchQuery,
    ) -> Result<Vec<String>, Error> {
        let m = self.mailbox(mailbox_id).await?;
        if m.no_select {
            return Ok(Vec::new());
        }
        let (mut criteria, utf8) = match &self.opts.dialect.search_criteria {
            Some(f) => f(q),
            None => search_criteria(q),
        };
        if criteria.is_empty() {
            criteria = vec![Arg::atom("ALL")];
        }
        if utf8 {
            criteria.splice(0..0, [Arg::atom("CHARSET"), Arg::atom("UTF-8")]);
        }
        let uids = with_conn!(self, c, {
            if c.selected().is_none_or(|s| s.name != m.name) {
                let sel = imapc::SelectOptions {
                    read_only: true,
                    ..imapc::SelectOptions::default()
                };
                c.select(&m.name, sel).await?;
            }
            Ok(c.search_uids(&criteria).await?)
        })?;
        let mut ids = Vec::new();
        for part in uids.chunks(900) {
            let sql = format!(
                "SELECT email_id FROM memberships WHERE mailbox_id = ? AND uid IN ({})",
                vec!["?"; part.len()].join(", ")
            );
            let mut query = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql)).bind(&m.id);
            for uid in part {
                query = query.bind(i64::from(*uid));
            }
            ids.extend(query.fetch_all(self.idx.db()).await?);
        }
        Ok(ids)
    }
}

/// The standard IMAP form of `q`: every key ANDed.
pub(super) fn search_criteria(q: &SearchQuery) -> (Vec<Arg>, bool) {
    let mut out = Vec::new();
    let mut utf8 = false;
    let mut add = |key: &str, v: &str| {
        out.push(Arg::atom(key));
        out.push(Arg::from(v));
        utf8 = utf8 || !v.is_ascii();
    };
    for v in &q.text {
        add("TEXT", v);
    }
    for v in &q.body {
        add("BODY", v);
    }
    for v in &q.bcc {
        add("BCC", v);
    }
    for h in &q.header {
        let Some(name) = h.first() else { continue };
        let value = h.get(1).map_or("", String::as_str);
        out.push(Arg::atom("HEADER"));
        out.push(Arg::from(name.as_str()));
        out.push(Arg::from(value));
        utf8 = utf8 || !name.is_ascii() || !value.is_ascii();
    }
    (out, utf8)
}

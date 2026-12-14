use std::error::Error as StdError;
use std::time::Instant;

use serde::Serialize;

use super::Service;
use crate::model::GoTime;
use crate::pkg::jmapserver::UPSTREAM_UNREACHABLE;
use crate::service::upstream::{
    self, SENT_COPY_AUTO, SENT_COPY_GATEWAY, SENT_COPY_SERVER, SENT_COPY_WAIT, SendError,
};

/// Sent-copy errors.
#[derive(Debug, thiserror::Error)]
pub enum SentCopyError {
    #[error("invalid sent copy strategy")]
    Invalid,
    #[error("upstream not running")]
    UpstreamNotRunning,
    #[error("upstream cannot run a test send")]
    CannotTestSend,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// The outcome of a test send. On failure code, msg and detail follow the
/// connection-test scheme (detail: the server's words, admin only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SentCopyTest {
    pub ok: bool,
    /// The strategy now stored.
    #[serde(rename = "sentCopy")]
    pub sent_copy: String,
    /// What the test saw: the server kept its own copy in Sent.
    #[serde(rename = "serverSaves")]
    pub server_saves: bool,
    #[serde(rename = "waitedMs")]
    pub waited_ms: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub code: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub msg: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// The SMTP reply behind a failed test send, if any.
fn send_reply<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a str> {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some(se) = e.downcast_ref::<SendError>() {
            return Some(&se.reply);
        }
        if let Some(ue) = e.downcast_ref::<upstream::Error>()
            && let Some(se) = ue.err.downcast_ref::<SendError>()
        {
            return Some(&se.reply);
        }
        cur = e.source();
    }
    None
}

impl Service {
    /// Stores an upstream's sent-copy strategy.
    pub async fn set_sent_copy(&self, account_id: &str, mode: &str) -> Result<(), SentCopyError> {
        if ![SENT_COPY_AUTO, SENT_COPY_GATEWAY, SENT_COPY_SERVER].contains(&mode) {
            return Err(SentCopyError::Invalid);
        }
        sqlx::query("UPDATE upstreams SET sent_copy = ?, updated_at = ? WHERE public_id = ?")
            .bind(mode)
            .bind(GoTime::now())
            .bind(account_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// Sends a message to the upstream's own address, watches Sent for the
    /// server's copy and stores the strategy that matches.
    pub async fn test_sent_copy(&self, account_id: &str) -> Result<SentCopyTest, SentCopyError> {
        let (up, uerr) = self.mgr.lookup(account_id);
        let up = match (up, uerr) {
            (Some(up), None) => up,
            (Some(up), Some(e)) if e.status == UPSTREAM_UNREACHABLE => up,
            _ => return Err(SentCopyError::UpstreamNotRunning),
        };
        let Some(tester) = up.as_sent_copy_tester() else {
            return Err(SentCopyError::CannotTestSend);
        };
        let wait = self
            .opts
            .sent_copy_wait
            .filter(|w| !w.is_zero())
            .unwrap_or(SENT_COPY_WAIT);
        let start = Instant::now();
        let saves = tester.test_sent_copy(wait).await;
        let mut res = SentCopyTest {
            waited_ms: i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX),
            ..SentCopyTest::default()
        };
        let saves = match saves {
            Ok(s) => s,
            Err(e) => {
                let mut f = upstream::probe_failure(&e);
                if let Some(reply) = send_reply(&e).filter(|r| !r.is_empty()) {
                    f.detail = reply.to_owned();
                }
                (res.code, res.msg, res.detail) = (f.code, f.msg, f.detail);
                let stored: Option<String> = sqlx::query_scalar(
                    "SELECT sent_copy FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1",
                )
                .bind(account_id)
                .fetch_optional(&self.db)
                .await
                .ok()
                .flatten();
                res.sent_copy = stored.unwrap_or_default();
                return Ok(res);
            }
        };
        res.ok = true;
        res.server_saves = saves;
        res.sent_copy = if saves {
            SENT_COPY_SERVER
        } else {
            SENT_COPY_GATEWAY
        }
        .to_owned();
        self.set_sent_copy(account_id, &res.sent_copy).await?;
        Ok(res)
    }
}

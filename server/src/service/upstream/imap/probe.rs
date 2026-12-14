use std::time::Duration;

use super::{capabilities, connect, default_sign_in, send::dial_smtp};
use crate::service::upstream::{Config, ProbePart, ProbeReport, probe_failure};

/// Bounds a whole connection test.
const PROBE_TIMEOUT: Duration = Duration::from_secs(45);

/// A connection test that ran out of time.
#[derive(Debug, thiserror::Error)]
#[error("connection test timed out")]
struct ProbeTimeout(#[source] tokio::time::error::Elapsed);

/// Tests the IMAP and SMTP servers of `cfg`: sign in, capabilities, and for
/// SMTP EHLO + AUTH without sending anything.
pub async fn probe(cfg: &Config) -> ProbeReport {
    probe_within(cfg, PROBE_TIMEOUT).await
}

/// [`probe`] with one deadline for both servers, QUIT included.
pub(super) async fn probe_within(cfg: &Config, limit: Duration) -> ProbeReport {
    let deadline = tokio::time::Instant::now() + limit;
    let mut rep = ProbeReport::default();
    let imap = async {
        let mut c = connect(cfg, &default_sign_in(), None, None).await?;
        let caps = capabilities(&mut c).await;
        c.logout().await;
        Ok::<_, crate::service::upstream::Error>(caps)
    };
    rep.imap = match tokio::time::timeout_at(deadline, imap).await {
        Ok(Ok(caps)) => ProbePart {
            ok: true,
            capabilities: Some(caps),
            ..ProbePart::default()
        },
        Ok(Err(e)) => probe_failure(&e),
        Err(e) => probe_failure(&ProbeTimeout(e)),
    };
    if cfg.smtp.host.is_empty() {
        return rep;
    }
    let smtp = match tokio::time::timeout_at(deadline, dial_smtp(cfg)).await {
        Ok((Ok(mut c), mechs)) => {
            // Signed in is the result; QUIT only must not outlast the test.
            let _ = tokio::time::timeout_at(deadline, c.quit()).await;
            ProbePart {
                ok: true,
                auth: mechs,
                ..ProbePart::default()
            }
        }
        Ok((Err(e), mechs)) => ProbePart {
            auth: mechs,
            ..probe_failure(&e)
        },
        Err(e) => probe_failure(&ProbeTimeout(e)),
    };
    rep.smtp = Some(smtp);
    rep
}

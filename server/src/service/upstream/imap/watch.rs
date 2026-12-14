use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::{Upstream, is_operational};
use crate::pkg::imapc;
use crate::service::upstream::{Error, Hint, classify};

/// Re-issues IDLE before the 30-minute server timeout (RFC 2177 asks clients
/// to stay below 29 minutes).
const IDLE_RENEW: Duration = Duration::from_secs(25 * 60);
/// Keeps a connection without push alive.
const NOOP_EVERY: Duration = Duration::from_secs(5 * 60);

/// Hands watch events to the runner from the connection's reader.
type HintSink = Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<Hint>>>>;

impl Upstream {
    /// Holds the listening connection: NOTIFY for every personal mailbox when
    /// the server has it, else IDLE on INBOX. Other folders are polled by the
    /// runner.
    pub(super) async fn watch_changes(
        &self,
        stop: &CancellationToken,
        hint: &(dyn Fn(Hint) + Send + Sync),
    ) -> Result<(), Error> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Hint>();
        let selected = Arc::new(Mutex::new(String::new()));
        let sink: HintSink = Arc::new(Mutex::new(Some(tx)));
        let on_event: Arc<imapc::UnsolicitedFn> = {
            let selected = Arc::clone(&selected);
            let sink = Arc::clone(&sink);
            let account = self.cfg.account_id.clone();
            Arc::new(move |r: &imapc::Response| {
                tracing::debug!(account = %account, typ = %r.typ, num = r.num, "watch event");
                let h = match r.typ.as_str() {
                    "STATUS" => match imapc::parse_status(r) {
                        Some((name, _)) if !name.is_empty() => Hint { mailbox: name },
                        _ => return,
                    },
                    // A folder was created, renamed or deleted.
                    "LIST" => Hint::default(),
                    "EXISTS" | "EXPUNGE" | "FETCH" | "VANISHED" => Hint {
                        mailbox: selected
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone(),
                    },
                    _ => return,
                };
                if let Some(tx) = sink.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                    let _ = tx.send(h);
                }
            })
        };
        let session = async {
            // Stopping must not wait for a server that does not answer the dial.
            let mut c = tokio::select! {
                c = self.dial_with(Some(on_event)) => c?,
                () = stop.cancelled() => return Ok(()),
            };
            let res = self.watch_on(&mut c, stop, &selected).await;
            if stop.is_cancelled() {
                c.logout().await;
            } else {
                c.close();
            }
            res
        };
        tokio::pin!(session);
        // Hints are delivered as they come, while the connection waits.
        let res = loop {
            tokio::select! {
                res = &mut session => break res,
                Some(h) = rx.recv() => hint(h),
            }
        };
        sink.lock().unwrap_or_else(PoisonError::into_inner).take();
        while let Ok(h) = rx.try_recv() {
            hint(h);
        }
        match res {
            Err(_) if stop.is_cancelled() => Ok(()),
            other => other,
        }
    }

    async fn watch_on(
        &self,
        c: &mut imapc::Client,
        stop: &CancellationToken,
        selected: &Mutex<String>,
    ) -> Result<(), Error> {
        let caps = self.server_caps();
        let mut idle = caps.idle;
        if caps.notify {
            match c.notify_personal().await {
                Ok(()) => loop {
                    match c.wait(stop, IDLE_RENEW, None).await {
                        Ok(()) => {}
                        Err(imapc::Error::Cancelled) => return Ok(()),
                        Err(e) => return Err(classify("watch", e)),
                    }
                    if stop.is_cancelled() {
                        return Ok(());
                    }
                },
                Err(e) => {
                    let e = classify("notify", e);
                    if !is_operational(&e) {
                        return Err(e);
                    }
                    // NOTIFY refused (e.g. too many mailboxes): fall back to IDLE.
                    idle = true;
                }
            }
        }
        if idle {
            let folder = self.watch_folder().await;
            folder.clone_into(&mut selected.lock().unwrap_or_else(PoisonError::into_inner));
            let sel = imapc::SelectOptions {
                read_only: true,
                ..imapc::SelectOptions::default()
            };
            c.select(&folder, sel)
                .await
                .map_err(|e| classify("select", e))?;
            loop {
                match c.idle(stop, IDLE_RENEW, None).await {
                    Ok(()) => {}
                    Err(imapc::Error::Cancelled) => return Ok(()),
                    Err(e) => return Err(classify("watch", e)),
                }
                if stop.is_cancelled() {
                    return Ok(());
                }
            }
        }
        // No push at all: polling covers INBOX too. Keep the connection alive
        // anyway, so a dead server still shows up as unreachable.
        loop {
            tokio::select! {
                () = stop.cancelled() => return Ok(()),
                () = tokio::time::sleep(NOOP_EVERY) => {
                    c.noop().await.map_err(|e| classify("watch", e))?;
                }
            }
        }
    }
}

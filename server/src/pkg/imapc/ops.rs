use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, FixedOffset};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::client::{Arg, Client, Error, StatusError};
use super::fetch::{MessageFn, parse_fetch};
use super::uidset::{UidSet, parse_uid_set};
use super::wire::{Kind, Response, Value};

/// Store modes.
pub const STORE_ADD: &str = "+FLAGS.SILENT";
pub const STORE_REMOVE: &str = "-FLAGS.SILENT";
pub const STORE_REPLACE: &str = "FLAGS.SILENT";

/// Decides whether an untagged response ends IDLE or a wait early.
pub type WakeFn<'a> = dyn FnMut(&Response) -> bool + Send + 'a;

const DONE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_secs(30);

/// The COPYUID response code: source UIDs map to destination UIDs in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyUid {
    pub uid_validity: u32,
    pub source: UidSet,
    pub dest: UidSet,
}

impl CopyUid {
    /// Source UID → destination UID; empty when the sets do not line up.
    pub fn map(&self) -> HashMap<u32, u32> {
        if self.source.len() != self.dest.len() {
            return HashMap::new();
        }
        self.source
            .iter()
            .copied()
            .zip(self.dest.iter().copied())
            .collect()
    }
}

/// The APPENDUID response code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppendUid {
    pub uid_validity: u32,
    pub uid: u32,
}

fn parse_copy_uid(code: &str, args: &[Value]) -> Option<CopyUid> {
    if code != "COPYUID" {
        return None;
    }
    let [validity, src, dst, ..] = args else {
        return None;
    };
    Some(CopyUid {
        uid_validity: u32::try_from(validity.num).unwrap_or_default(),
        source: parse_uid_set(&src.string()).ok()?,
        dest: parse_uid_set(&dst.string()).ok()?,
    })
}

impl Client {
    /// Changes flags of UIDs. With CONDSTORE enabled the server answers with
    /// FETCH (UID MODSEQ ...) for each changed message, which go to `f`.
    pub async fn store<S: AsRef<str>>(
        &mut self,
        uids: &UidSet,
        mode: &str,
        flags: &[S],
        mut f: Option<&mut MessageFn<'_>>,
    ) -> Result<(), Error> {
        let list = Arg::List(flags.iter().map(|x| Arg::atom(x.as_ref())).collect());
        self.execute(
            "UID STORE",
            Some(&mut |r: &Response| {
                if r.typ == "FETCH"
                    && let Some(f) = f.as_deref_mut()
                    && let Ok(m) = parse_fetch(r)
                {
                    f(m);
                }
            }),
            &[Arg::atom(uids.compact()), Arg::atom(mode), list],
        )
        .await
        .map(drop)
    }

    /// Runs UID SEARCH with raw criteria (e.g. `ALL`, `HEADER Message-ID <x>`).
    pub async fn search_uids(&mut self, criteria: &[Arg]) -> Result<UidSet, Error> {
        let mut out = UidSet::default();
        self.execute(
            "UID SEARCH",
            Some(&mut |r: &Response| match r.typ.as_str() {
                "SEARCH" => {
                    for v in &r.fields {
                        if v.kind == Kind::Number {
                            out.push(u32::try_from(v.num).unwrap_or_default());
                        }
                    }
                }
                "ESEARCH" => {
                    for pair in r.fields.windows(2) {
                        if let [key, val] = pair
                            && key.is_atom("ALL")
                            && let Ok(set) = parse_uid_set(&val.string())
                        {
                            out.extend(set.iter());
                        }
                    }
                }
                _ => {}
            }),
            criteria,
        )
        .await?;
        Ok(out)
    }

    /// Moves UIDs with UID MOVE. The COPYUID code arrives in an untagged OK
    /// (RFC 6851).
    pub async fn move_uids(&mut self, uids: &UidSet, dest: &str) -> Result<Option<CopyUid>, Error> {
        let mut cu = None;
        let resp = self
            .execute(
                "UID MOVE",
                Some(&mut |r: &Response| {
                    if r.typ == "OK" && r.code == "COPYUID" {
                        cu = parse_copy_uid(&r.code, &r.code_args);
                    }
                }),
                &[Arg::atom(uids.compact()), Arg::mailbox(dest)],
            )
            .await?;
        Ok(cu.or_else(|| parse_copy_uid(&resp.code, &resp.code_args)))
    }

    /// Copies UIDs.
    pub async fn copy(&mut self, uids: &UidSet, dest: &str) -> Result<Option<CopyUid>, Error> {
        let resp = self
            .execute(
                "UID COPY",
                None,
                &[Arg::atom(uids.compact()), Arg::mailbox(dest)],
            )
            .await?;
        Ok(parse_copy_uid(&resp.code, &resp.code_args))
    }

    /// Stores a message. Without `date` the server uses now.
    pub async fn append<S: AsRef<str>>(
        &mut self,
        mailbox: &str,
        flags: &[S],
        date: Option<DateTime<FixedOffset>>,
        msg: &[u8],
    ) -> Result<Option<AppendUid>, Error> {
        let mut args = vec![
            Arg::mailbox(mailbox),
            Arg::List(flags.iter().map(|f| Arg::atom(f.as_ref())).collect()),
        ];
        if let Some(d) = date {
            args.push(Arg::from(d.format("%d-%b-%Y %H:%M:%S %z").to_string()));
        }
        args.push(Arg::Literal(msg.to_vec()));
        let resp = self.execute("APPEND", None, &args).await?;
        if resp.code == "APPENDUID"
            && let [validity, uid, ..] = resp.code_args.as_slice()
        {
            return Ok(Some(AppendUid {
                uid_validity: u32::try_from(validity.num).unwrap_or_default(),
                uid: u32::try_from(uid.num).unwrap_or_default(),
            }));
        }
        Ok(None)
    }

    /// Permanently removes UIDs marked \Deleted (UIDPLUS); without UIDPLUS it
    /// falls back to EXPUNGE, which also removes other \Deleted messages.
    pub async fn uid_expunge(&mut self, uids: &UidSet) -> Result<(), Error> {
        if self.has("UIDPLUS") {
            return self
                .execute("UID EXPUNGE", None, &[Arg::atom(uids.compact())])
                .await
                .map(drop);
        }
        self.execute("EXPUNGE", None, &[]).await.map(drop)
    }

    /// Runs IDLE until `stop` is cancelled, `max_wait` passes, or `wake`
    /// returns true for an untagged response, then sends DONE. Responses also
    /// reach [`super::Options::unsolicited`]. It returns `Ok` after a normal
    /// DONE and [`Error::Cancelled`] (connection still usable) after a stop.
    pub async fn idle(
        &mut self,
        stop: &CancellationToken,
        max_wait: Duration,
        wake: Option<&mut WakeFn<'_>>,
    ) -> Result<(), Error> {
        if !self.has("IDLE") {
            return Err(Error::IdleUnsupported);
        }
        guarded!(self, self.run_idle(stop, max_wait, wake))
    }

    async fn run_idle(
        &mut self,
        stop: &CancellationToken,
        max_wait: Duration,
        mut wake: Option<&mut WakeFn<'_>>,
    ) -> Result<(), Error> {
        let tag = self.next_tag();
        self.write(format!("{tag} IDLE\r\n").as_bytes()).await?;
        loop {
            let resp = self.read(None).await?;
            match resp.tag.as_str() {
                "+" => break,
                "*" => self.untagged(&resp, None),
                _ => return Err(StatusError::from_response("IDLE", &resp).into()),
            }
        }

        // Idling: no read deadline. Only wait for the next response to start,
        // so a timer or stop never interrupts a response half read.
        let sleep = tokio::time::sleep(max_wait);
        tokio::pin!(sleep);
        let mut stopped = false;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    stopped = true;
                    break;
                }
                () = &mut sleep => break,
                r = self.readable() => r?,
            }
            let resp = self.read(None).await?;
            if resp.tag == "*" {
                self.untagged(&resp, None);
                if resp.typ == "BYE" {
                    self.close();
                    return Err(StatusError::from_response("IDLE", &resp).into());
                }
                if let Some(w) = wake.as_deref_mut()
                    && w(&resp)
                {
                    break;
                }
                continue;
            }
            if resp.tag == tag {
                // The server ended IDLE on its own.
                return finish_idle(&resp, false);
            }
        }

        let timeout = self.opts.timeout;
        match tokio::time::timeout(DONE_WRITE_TIMEOUT, self.write(b"DONE\r\n")).await {
            Ok(res) => res?,
            Err(_) => return Err(Error::Timeout(DONE_WRITE_TIMEOUT)),
        }
        loop {
            let resp = self.read_within(timeout, None).await?;
            if resp.tag == "*" {
                self.untagged(&resp, None);
                if resp.typ == "BYE" {
                    self.close();
                    return Err(StatusError::from_response("IDLE", &resp).into());
                }
                continue;
            }
            if resp.tag == tag {
                return finish_idle(&resp, stopped);
            }
        }
    }

    /// Sends NOTIFY SET STATUS for all personal mailboxes (RFC 5465): message
    /// arrivals, expunges and flag changes in any mailbox arrive as STATUS
    /// responses, mailbox creation / rename / deletion as LIST responses.
    pub async fn notify_personal(&mut self) -> Result<(), Error> {
        let events = Arg::List(
            [
                "MessageNew",
                "MessageExpunge",
                "FlagChange",
                "MailboxName",
                "SubscriptionChange",
            ]
            .into_iter()
            .map(Arg::atom)
            .collect(),
        );
        self.execute(
            "NOTIFY",
            None,
            &[
                Arg::atom("SET"),
                Arg::atom("STATUS"),
                Arg::List(vec![Arg::atom("personal"), events]),
            ],
        )
        .await
        .map(drop)
    }

    /// Delivers unsolicited responses (after NOTIFY) to
    /// [`super::Options::unsolicited`] until `stop` is cancelled or `max_wait`
    /// passes. It idles when the server has IDLE and otherwise sends NOOP every
    /// 30 seconds. `wake` ends the wait early; it returns `Ok` then.
    pub async fn wait(
        &mut self,
        stop: &CancellationToken,
        max_wait: Duration,
        mut wake: Option<&mut WakeFn<'_>>,
    ) -> Result<(), Error> {
        if self.has("IDLE") {
            return self.idle(stop, max_wait, wake).await;
        }
        let deadline = Instant::now() + max_wait;
        while Instant::now() < deadline {
            let mut woken = false;
            self.execute(
                "NOOP",
                Some(&mut |r: &Response| {
                    if let Some(w) = wake.as_deref_mut()
                        && w(r)
                    {
                        woken = true;
                    }
                }),
                &[],
            )
            .await?;
            if woken {
                return Ok(());
            }
            let pause = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
            tokio::select! {
                () = stop.cancelled() => return Err(Error::Cancelled),
                () = tokio::time::sleep(pause) => {}
            }
        }
        Ok(())
    }
}

fn finish_idle(resp: &Response, stopped: bool) -> Result<(), Error> {
    if resp.typ != "OK" {
        return Err(StatusError::from_response("IDLE", resp).into());
    }
    if stopped {
        return Err(Error::Cancelled);
    }
    Ok(())
}

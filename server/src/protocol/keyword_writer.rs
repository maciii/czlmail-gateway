//! Single-placement keyword writes, without transport or startup registration.
//! Keep one writer on the trusted account owner, never one per request.
//! This serializes only calls through that owner: the sync engine and other
//! mutators still need to participate in the account's exclusive write lease.
use super::keyword_update::{
    KeywordChange, KeywordMethodError, KeywordSetResult, KeywordWorkerError as Error,
    ScopedKeywordPort, apply_keyword_update,
};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, sync::Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub mailbox: String,
    pub uid: u32,
    pub uid_validity: u32,
}

pub struct Located {
    pub placement: Placement,
    pub keywords: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreMode {
    Add,
    Remove,
}

/// These operations must share the same authenticated account and write lease.
/// No API-supplied mailbox name or database path participates in selection.
pub trait KeywordBackend {
    fn state(&mut self) -> Result<String, Error>;
    fn ready(&mut self) -> Result<(), Error>;
    /// None means missing. Reject ambiguous/multiple physical placements rather
    /// than silently changing only one. Virtual label memberships do not count.
    fn locate(&mut self, message: &str) -> Result<Option<Located>, Error>;
    /// Select a writable mailbox and confirm its UIDVALIDITY without writing.
    fn select(&mut self, target: &Placement) -> Result<(), Error>;
    /// Synchronous command acknowledgement, not a queue receipt. Forward each
    /// FETCH in arrival order. A rejected command with known zero effects may
    /// use Refused/Missing. An uncertain outcome must return Unavailable.
    fn store(
        &mut self,
        target: &Placement,
        mode: StoreMode,
        flags: &[String],
        fetched: &mut dyn FnMut(u32, u64),
    ) -> Result<(), Error>;
    /// Recheck placement and owner in the transaction. Apply the legacy
    /// stale-MODSEQ rules, keyword flags, counts and changelog atomically.
    /// Return only after commit; never report an uncertain commit as success.
    fn commit(
        &mut self,
        message: &str,
        target: &Placement,
        keywords: &BTreeSet<String>,
        modseq: u64,
    ) -> Result<(), Error>;
    /// Schedule reconciliation without replaying STORE or re-entering the lock.
    fn reconcile(&mut self, target: &Placement);
}

#[derive(Default)]
pub struct KeywordWriter {
    // Remains set after an uncertain acknowledgement/commit. Reconciliation
    // must finish before the account owner can replace a quarantined writer.
    blocked: Mutex<bool>,
}

impl KeywordWriter {
    pub fn update(
        &self,
        backend: &mut impl KeywordBackend,
        message: &str,
        if_in_state: Option<&str>,
        patch: &Map<String, Value>,
    ) -> Result<KeywordSetResult, KeywordMethodError> {
        let unavailable = || KeywordMethodError::Worker(Error::Unavailable);
        let mut blocked = self.blocked.lock().map_err(|_| unavailable())?;
        if *blocked {
            return Err(unavailable());
        }
        let mut port = Session { backend, selected: None, uncertain: false };
        let result = apply_keyword_update(&mut port, message, if_in_state, patch);
        if port.uncertain {
            *blocked = true;
            if let Some(target) = port.selected.as_ref() {
                port.backend.reconcile(target);
            }
        }
        result
    }
}

struct Session<'a, B> {
    backend: &'a mut B,
    selected: Option<Placement>,
    uncertain: bool,
}

fn flag(word: &str) -> String {
    match word {
        "$seen" => "\\Seen",
        "$flagged" => "\\Flagged",
        "$draft" => "\\Draft",
        "$answered" => "\\Answered",
        other => other,
    }.to_owned()
}

impl<B: KeywordBackend> ScopedKeywordPort for Session<'_, B> {
    fn email_state(&mut self) -> Result<String, Error> {
        let state = self.backend.state()?;
        // If the final read failed after a successful STORE, the caller
        // cannot safely infer whether a retry is needed.
        self.uncertain = false;
        Ok(state)
    }

    fn online(&mut self) -> Result<(), Error> {
        self.backend.ready()
    }

    fn current_keywords(&mut self, message: &str) -> Result<Option<BTreeSet<String>>, Error> {
        let Some(row) = self.backend.locate(message)? else {
            return Ok(None);
        };
        if row.placement.mailbox.is_empty() || row.placement.uid == 0 {
            return Err(Error::Storage);
        }
        self.selected = Some(row.placement);
        Ok(Some(row.keywords))
    }

    fn apply_acknowledged(&mut self, message: &str, delta: &KeywordChange) -> Result<(), Error> {
        let target = self.selected.as_ref().ok_or(Error::Missing)?;
        self.backend.select(target)?;
        let mut modseq = 0;
        for (mode, words) in [(StoreMode::Add, &delta.add), (StoreMode::Remove, &delta.remove)] {
            if words.is_empty() {
                continue;
            }
            let flags: Vec<_> = words.iter().map(|k| flag(k)).collect();
            let ack = self.backend.store(target, mode, &flags, &mut |uid, seq| {
                if uid == target.uid {
                    modseq = seq;
                }
            });
            if let Err(err) = ack {
                // Only a definite rejection before the first acknowledged
                // command can be surfaced as a clean per-object failure.
                if !self.uncertain && matches!(err, Error::Refused | Error::Missing) {
                    return Err(err);
                }
                self.uncertain = true;
                return Err(Error::Unavailable);
            }
            self.uncertain = true;
        }
        // Rebase the acknowledged delta on the latest index, not on the
        // pre-STORE snapshot. Never reuse an old UID after a rebind.
        let mut row = self.backend.locate(message).map_err(|_| Error::Storage)?
            .ok_or(Error::Storage)?;
        if &row.placement != target {
            return Err(Error::Storage);
        }
        row.keywords.extend(delta.add.iter().cloned());
        for k in &delta.remove {
            row.keywords.remove(k);
        }
        self.backend.commit(message, target, &row.keywords, modseq)
            .map_err(|_| Error::Storage)
    }
}

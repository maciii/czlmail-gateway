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

/// A provider readback from the reselected mailbox, never the original
/// requested delta. The named placement must come from the readback itself.
pub struct ObservedKeywords {
    pub placement: Placement,
    pub keywords: BTreeSet<String>,
    pub modseq: std::num::NonZeroU64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RepairCommit {
    /// The exact observed membership and flags were committed, or are already
    /// stored at this sequence. Counts and changelog share that transaction.
    Current,
    /// The local transaction saw a newer sequence or a changed membership.
    Obsolete,
}

/// Recovery is distinct from the request path; a dedicated owner-side handler
/// must call it after the queued reconciliation signal, under the same lease.
/// The provider read must be a fresh fetch from the current UIDVALIDITY, not a
/// cached value or a new STORE. Unsupported reads leave the writer blocked.
pub trait KeywordRecoveryBackend: KeywordBackend {
    fn observe(&mut self, target: &Placement) -> Result<ObservedKeywords, Error>;
    fn commit_observed(
        &mut self,
        message: &str,
        observation: &ObservedKeywords,
    ) -> Result<RepairCommit, Error>;
}

struct PendingRepair {
    message: String,
    target: Placement,
}

#[derive(Default)]
pub struct KeywordWriter {
    // Intentionally in memory. A future persistent owner must reconstruct
    // this fence, or synchronize the account before exposing writes on boot.
    blocked: Mutex<Option<PendingRepair>>,
}

impl KeywordWriter {
    fn write_blocked(&self)->bool{self.blocked.lock().map_or(true,|b|b.is_some())}
    /// Repair one quarantined update without replaying the requested delta.
    /// False means no repair was pending. True means authoritative flags were
    /// reconciled and the state is readable; it is not success for the old call.
    pub fn repair(&self, backend: &mut impl KeywordRecoveryBackend) -> Result<bool, Error> {
        let mut blocked = self.blocked.lock().map_err(|_| Error::Unavailable)?;
        let Some(pending) = blocked.as_ref() else {
            return Ok(false);
        };
        backend.ready()?;
        let current = backend.locate(&pending.message)?.ok_or(Error::Missing)?;
        if current.placement != pending.target {
            return Err(Error::Unavailable);
        }
        let observed = backend.observe(&pending.target)?;
        if observed.placement != pending.target {
            return Err(Error::Unavailable);
        }
        if backend.commit_observed(&pending.message, &observed)? != RepairCommit::Current {
            return Err(Error::Unavailable);
        }
        backend.state()?;
        *blocked = None;
        Ok(true)
    }


    pub fn update(
        &self,
        backend: &mut impl KeywordBackend,
        message: &str,
        if_in_state: Option<&str>,
        patch: &Map<String, Value>,
    ) -> Result<KeywordSetResult, KeywordMethodError> {
        let unavailable = || KeywordMethodError::Worker(Error::Unavailable);
        let mut blocked = self.blocked.lock().map_err(|_| unavailable())?;
        if blocked.is_some() {
            return Err(unavailable());
        }
        let mut port = Session { backend, selected: None, uncertain: false };
        let result = apply_keyword_update(&mut port, message, if_in_state, patch);
        if port.uncertain {
            let target = port.selected.take().ok_or_else(unavailable)?;
            *blocked = Some(PendingRepair { message: message.into(), target: target.clone() });
            // The hook enqueues only; actual repair runs later under this lock.
            port.backend.reconcile(&target);
        }
        result
    }
}

/// Exclusive account-scoped backend owner for the keyword path. Construct it
/// only after trustworthy account resolution and authoritative startup sync.
/// Ownership prevents supplying a different connection/provider during repair.
/// It does not serialize sync jobs or other processes that bypass this owner.
pub struct ScopedKeywordOwner<B> {
    backend: Mutex<B>,
    writer: KeywordWriter,
}

/// The trusted runner supplies the last authoritative startup synchronization
/// state for this exact backend. A readiness flag or an on-disk state string
/// alone is not evidence of startup synchronization.
pub trait StartupSyncedBackend: KeywordBackend {
    fn startup_sync_state(&mut self) -> Result<String, Error>;
}

impl<B> ScopedKeywordOwner<B> {
    pub(super) fn write_blocked(&self)->bool{self.writer.write_blocked()}
}

impl<B: StartupSyncedBackend> ScopedKeywordOwner<B> {
    pub fn after_startup_sync(mut backend: B) -> Result<Self, Error> {
        let epoch_state = backend.startup_sync_state()?;
        backend.ready()?;
        if epoch_state.is_empty() || backend.state()? != epoch_state {
            return Err(Error::Unavailable);
        }
        Ok(Self { backend: Mutex::new(backend), writer: KeywordWriter::default() })
    }
}

impl<B: KeywordBackend> ScopedKeywordOwner<B> {
    pub fn update(
        &self,
        message: &str,
        if_in_state: Option<&str>,
        patch: &Map<String, Value>,
    ) -> Result<KeywordSetResult, KeywordMethodError> {
        let mut backend = self.backend.lock()
            .map_err(|_| KeywordMethodError::Worker(Error::Unavailable))?;
        self.writer.update(&mut *backend, message, if_in_state, patch)
    }
}

impl<B: KeywordRecoveryBackend> ScopedKeywordOwner<B> {
    pub fn repair(&self) -> Result<bool, Error> {
        let mut backend = self.backend.lock().map_err(|_| Error::Unavailable)?;
        self.writer.repair(&mut *backend)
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
        if row.placement.mailbox.is_empty() || row.placement.uid == 0 || row.placement.uid_validity == 0 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fake {
        words: BTreeSet<String>,
        modseq: u64,
        operations: Vec<StoreMode>,
        scheduled: usize,
        select_epoch: u32,
        repair_is_obsolete: bool,
        repair_commits: usize,
    }

    impl KeywordBackend for Fake {
        fn state(&mut self) -> Result<String, Error> {
            Ok(self.modseq.to_string())
        }
        fn ready(&mut self) -> Result<(), Error> {
            Ok(())
        }
        fn locate(&mut self, _: &str) -> Result<Option<Located>, Error> {
            Ok(Some(Located {
                placement: Placement { mailbox: "owned".into(), uid: 4, uid_validity: 19 },
                keywords: self.words.clone(),
            }))
        }
        fn select(&mut self, _: &Placement) -> Result<(), Error> {
            Ok(())
        }
        fn store(
            &mut self,
            _: &Placement,
            mode: StoreMode,
            _: &[String],
            _: &mut dyn FnMut(u32, u64),
        ) -> Result<(), Error> {
            self.operations.push(mode);
            match mode {
                StoreMode::Add => Ok(()),
                StoreMode::Remove => Err(Error::Unavailable),
            }
        }
        fn commit(
            &mut self,
            _: &str,
            _: &Placement,
            _: &BTreeSet<String>,
            _: u64,
        ) -> Result<(), Error> {
            panic!("uncertain provider result must not commit the requested delta")
        }
        fn reconcile(&mut self, _: &Placement) {
            self.scheduled += 1;
        }
    }

    impl KeywordRecoveryBackend for Fake {
        fn observe(&mut self, target: &Placement) -> Result<ObservedKeywords, Error> {
            let mut placement = target.clone();
            placement.uid_validity = self.select_epoch;
            Ok(ObservedKeywords {
                placement,
                // The provider applied Add; the old flag is still present.
                keywords: BTreeSet::from(["new".into(), "old".into()]),
                modseq: std::num::NonZeroU64::new(24).unwrap(),
            })
        }
        fn commit_observed(
            &mut self,
            _: &str,
            observation: &ObservedKeywords,
        ) -> Result<RepairCommit, Error> {
            if self.repair_is_obsolete {
                return Ok(RepairCommit::Obsolete);
            }
            self.words.clone_from(&observation.keywords);
            self.modseq = observation.modseq.get();
            self.repair_commits += 1;
            Ok(RepairCommit::Current)
        }
    }

    #[test]
    fn partial_store_stays_blocked_until_fresh_readback_commits() {
        let writer = KeywordWriter::default();
        let mut fake = Fake {
            words: BTreeSet::from(["old".into()]),
            modseq: 20,
            operations: vec![],
            scheduled: 0,
            select_epoch: 20,
            repair_is_obsolete: true,
            repair_commits: 0,
        };
        let patch = json!({"keywords": {"new": true}});
        let patch = patch.as_object().unwrap();
        assert_eq!(
            writer.update(&mut fake, "email", Some("20"), patch),
            Err(KeywordMethodError::Worker(Error::Unavailable))
        );
        assert_eq!(fake.operations, [StoreMode::Add, StoreMode::Remove]);
        assert_eq!(fake.scheduled, 1);
        assert_eq!(writer.repair(&mut fake), Err(Error::Unavailable));
        assert_eq!(fake.repair_commits, 0);
        fake.select_epoch = 19;
        assert_eq!(writer.repair(&mut fake), Err(Error::Unavailable));
        assert_eq!(fake.repair_commits, 0);
        assert_eq!(
            writer.update(&mut fake, "email", None, patch),
            Err(KeywordMethodError::Worker(Error::Unavailable))
        );
        fake.repair_is_obsolete = false;
        assert_eq!(writer.repair(&mut fake), Ok(true));
        assert_eq!(fake.repair_commits, 1);
        assert_eq!(fake.modseq, 24);
        assert_eq!(fake.words, BTreeSet::from(["new".into(), "old".into()]));
        assert_eq!(writer.repair(&mut fake), Ok(false));
        assert_eq!(fake.operations, [StoreMode::Add, StoreMode::Remove]);
    }
}

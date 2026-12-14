//! The keyword protocol's adapter for a detached or service-owned Go SQLite
//! index and an injected provider. This does not open a database or establish
//! account ownership, discover credentials, start a network client, or register
//! a write route. A trusted owner must bind both inputs to the same account.
use super::keyword_update::KeywordWorkerError as Error;
use super::keyword_writer::{
    KeywordBackend, KeywordRecoveryBackend, Located, ObservedKeywords, Placement,
    RepairCommit, StartupSyncedBackend, StoreMode,
};
use crate::mailindex::keyword_tx::{
    ObservationCommit, commit_acknowledged_keywords, commit_observed_keywords,
};
use rusqlite::{Connection, params};
use std::{collections::{BTreeMap, BTreeSet}, num::NonZeroU32};

/// Provider already bound to the same account as the connection. Enqueueing
/// reconciliation must be non-blocking with respect to the owner (no reentry).
pub trait AccountKeywordProvider {
    fn startup_state(&mut self) -> Result<String, Error>;
    fn ready(&mut self) -> Result<(), Error>;
    fn select(&mut self, placement: &Placement) -> Result<(), Error>;
    fn store(
        &mut self, placement: &Placement, mode: StoreMode, flags: &[String],
        fetched: &mut dyn FnMut(u32, u64),
    ) -> Result<(), Error>;
    fn fetch(&mut self, placement: &Placement) -> Result<ObservedKeywords, Error>;
    fn queue_reconciliation(&mut self, placement: &Placement);
    fn reconciliation_committed(&mut self){}
    /// A notification sink may throw away deliveries; it must never roll back
    /// or retry the now-committed SQLite/provider change.
    fn on_index_commit(&mut self, _states: &BTreeMap<&'static str, String>) {}
}

pub struct OwnedKeywordIndex<P> {
    db: Connection,
    provider: P,
}

impl<P: AccountKeywordProvider> OwnedKeywordIndex<P> {
    /// No request-derived locator participates here. A migration-owned
    /// connection must be obtained before passing it to this constructor.
    pub fn new(db: Connection, provider: P) -> Self {
        Self { db, provider }
    }
}

impl<P: AccountKeywordProvider> KeywordBackend for OwnedKeywordIndex<P> {
    fn state(&mut self) -> Result<String, Error> {
        self.db.query_row(
            "SELECT generation||'-'||email_seq FROM index_meta WHERE id=1 AND ready",
            [], |r| r.get(0),
        ).map_err(|_| Error::Storage)
    }
    fn ready(&mut self) -> Result<(), Error> {
        let ready: bool = self.db.query_row(
            "SELECT ready FROM index_meta WHERE id=1", [], |r| r.get(0),
        ).map_err(|_| Error::Storage)?;
        if !ready {
            return Err(Error::Unavailable);
        }
        self.provider.ready()
    }

    fn locate(&mut self, message: &str) -> Result<Option<Located>, Error> {
        let mut q = self.db.prepare(
            "SELECT m.mailbox_id,m.uid,b.uid_validity,e.keywords
             FROM memberships m JOIN mailboxes b ON b.id=m.mailbox_id
             JOIN emails e ON e.id=m.email_id
             WHERE m.email_id=? AND b.virtual=0 AND e.orphaned_from=''
             LIMIT 2",
        ).map_err(|_| Error::Storage)?;
        let mut rows = q.query(params![message]).map_err(|_| Error::Storage)?;
        let Some(r) = rows.next().map_err(|_| Error::Storage)? else {
            return Ok(None);
        };
        let (mailbox, uid, epoch, raw): (String, u32, u32, String) = (
            r.get(0).map_err(|_| Error::Storage)?,
            r.get(1).map_err(|_| Error::Storage)?,
            r.get(2).map_err(|_| Error::Storage)?,
            r.get(3).map_err(|_| Error::Storage)?,
        );
        if rows.next().map_err(|_| Error::Storage)?.is_some() {
            return Err(Error::Unavailable);
        }
        let flags: BTreeMap<String, bool> =
            serde_json::from_str(&raw).map_err(|_| Error::Storage)?;
        Ok(Some(Located {
            placement: Placement { mailbox, uid, uid_validity: epoch },
            keywords: flags.into_iter().filter_map(|(word, on)| on.then_some(word)).collect(),
        }))
    }

    fn select(&mut self, placement: &Placement) -> Result<(), Error> {
        self.provider.select(placement)
    }
    fn store(
        &mut self, placement: &Placement, mode: StoreMode, flags: &[String],
        fetched: &mut dyn FnMut(u32, u64),
    ) -> Result<(), Error> {
        self.provider.store(placement, mode, flags, fetched)
    }
    fn commit(
        &mut self, id: &str, target: &Placement, keywords: &BTreeSet<String>, modseq: u64,
    ) -> Result<(), Error> {
        let epoch = NonZeroU32::new(target.uid_validity).ok_or(Error::Storage)?;
        let words = keywords.iter().map(String::as_str).collect();
        match commit_acknowledged_keywords(
            &mut self.db, id, &target.mailbox, target.uid, epoch, &words, modseq,
        ).map_err(|_| Error::Storage)? {
            ObservationCommit::Applied(states) => {
                match states.as_ref() {
                    Some(states)=>self.provider.on_index_commit(states),
                    None=>self.provider.on_index_commit(&BTreeMap::new()),
                }
                Ok(())
            }
            ObservationCommit::Obsolete => Err(Error::Unavailable),
        }
    }
    fn reconcile(&mut self, placement: &Placement) {
        self.provider.queue_reconciliation(placement);
    }
}

impl<P: AccountKeywordProvider> StartupSyncedBackend for OwnedKeywordIndex<P> {
    fn startup_sync_state(&mut self) -> Result<String, Error> {
        self.provider.startup_state()
    }
}

impl<P: AccountKeywordProvider> KeywordRecoveryBackend for OwnedKeywordIndex<P> {
    fn observe(&mut self, target: &Placement) -> Result<ObservedKeywords, Error> {
        self.provider.fetch(target)
    }
    fn commit_observed(
        &mut self, id: &str, observation: &ObservedKeywords,
    ) -> Result<RepairCommit, Error> {
        let target = &observation.placement;
        let epoch = NonZeroU32::new(target.uid_validity).ok_or(Error::Storage)?;
        let words = observation.keywords.iter().map(String::as_str).collect();
        let result = commit_observed_keywords(
            &mut self.db, id, &target.mailbox, target.uid, epoch, &words, observation.modseq,
        ).map_err(|_| Error::Storage)?;
        Ok(match result {
            ObservationCommit::Applied(states) => {
                match states.as_ref() {
                    Some(states)=>self.provider.on_index_commit(states),
                    None=>self.provider.on_index_commit(&BTreeMap::new()),
                }
                self.provider.reconciliation_committed();
                RepairCommit::Current
            }
            ObservationCommit::Obsolete => RepairCommit::Obsolete,
        })
    }
}

//! Explicit bounded multi-method JMAP composition for already owned fixture mounts.
//! Does not open transports, credentials, sqlite files, or background workers.
use super::{DetachedMailWriteMount,DetachedBatchEmailMount,DetachedIdentityMount,DetachedImportMount,DetachedKeywordMount,
    DetachedSubmissionMount,batch_email::OwnedEmailChanges,email_import::AccountAppender,
    identity_set::IdentityCommands,keyword_mount::DetachedMutationMount,keyword_writer::KeywordRecoveryBackend,
    submission_set::AccountDelivery};
const METHODS:[&str;5]=["Email/set","Email/import","EmailSubmission/set","Identity/set","Mailbox/set"];
use std::collections::BTreeMap;
const MAX_MOUNTS:usize=5*64;
#[derive(Clone,Copy)]
pub(super) enum Routing<'a>{
    None,
    Single(&'a dyn DetachedMutationMount),
    Bundle(&'a DetachedRoutes<'a>),
}
#[derive(Debug,thiserror::Error,PartialEq,Eq)]
pub enum RouteError{
    #[error("too many detached account mounts")]
    TooMany,
    #[error("ambiguous detached account method")]
    Duplicate,
}
/// Methods only sit in the explicit bundle for the duration of its borrow.
/// The application rechecks the named user's ownership and the current runner
/// lease per call, including after a JMAP result reference resolves.
#[derive(Default)]
pub struct DetachedRoutes<'a>{mounts:BTreeMap<&'a str,Vec<&'a dyn DetachedMutationMount>>,total:usize}
impl<'a> DetachedRoutes<'a>{
    pub fn new()->Self{Self::default()}
    fn add(&mut self,mount:&'a dyn DetachedMutationMount)->Result<(),RouteError>{
        if self.total>=MAX_MOUNTS{return Err(RouteError::TooMany);}
        let grouped=self.mounts.entry(mount.account()).or_default();
        if grouped.iter().any(|old|METHODS.into_iter().any(|m|old.accepts(m)&&mount.accepts(m))){
            return Err(RouteError::Duplicate);
        }
        grouped.push(mount);
        self.total+=1;
        Ok(())
    }
    pub fn email_writes<A:AccountAppender,B:OwnedEmailChanges>(
        &mut self,m:&'a DetachedMailWriteMount<A,B>,
    )->Result<(),RouteError>{self.add(m)}
    pub fn email_batches<B:OwnedEmailChanges>(&mut self,m:&'a DetachedBatchEmailMount<B>)->Result<(),RouteError>{
        self.add(m)
    }
    pub fn import<P:AccountAppender>(&mut self,m:&'a DetachedImportMount<P>)->Result<(),RouteError>{
        self.add(m)
    }
    pub(crate) fn email_write_family<A:AccountAppender,B:OwnedEmailChanges,M:super::mailbox_set::OwnedMailboxPort>(
        &mut self,writes:&'a DetachedMailWriteMount<A,B>,import:&'a DetachedImportMount<A>,
        mailbox:&'a super::DetachedMailboxMount<M>,
    )->Result<(),RouteError>{
        if self.total.saturating_add(3)>MAX_MOUNTS{return Err(RouteError::TooMany);}
        if writes.account()!=import.account()||writes.user()!=import.user()||writes.account()!=mailbox.account()||writes.user()!=mailbox.user(){return Err(RouteError::Duplicate);}
        let grouped=self.mounts.entry(writes.account()).or_default();
        if grouped.iter().any(|old|old.accepts("Email/set")||old.accepts("Email/import")||old.accepts("Mailbox/set")){
            return Err(RouteError::Duplicate);
        }
        grouped.push(writes);
        grouped.push(import);
        grouped.push(mailbox);
        self.total+=3;
        Ok(())
    }
    pub(crate) fn mailboxes<B:super::mailbox_set::OwnedMailboxPort>(&mut self,m:&'a super::DetachedMailboxMount<B>)
        ->Result<(),RouteError>{self.add(m)}
    pub fn keywords<B:KeywordRecoveryBackend>(&mut self,m:&'a DetachedKeywordMount<B>)->Result<(),RouteError>{
        self.add(m)
    }
    pub fn submission<D:AccountDelivery>(&mut self,m:&'a DetachedSubmissionMount<D>)->Result<(),RouteError>{
        self.add(m)
    }
    pub fn identities<B:IdentityCommands>(&mut self,m:&'a DetachedIdentityMount<B>)->Result<(),RouteError>{
        self.add(m)
    }
    pub(super) fn blocked(&self,account:&str)->bool{
        self.mounts.get(account).is_some_and(|group|group.iter().any(|m|m.write_blocked()))
    }
    pub(super) fn find(&self,method:&str,account:&str)->Option<&'a dyn DetachedMutationMount>{
        self.mounts.get(account)?.iter().copied().find(|m|m.accepts(method))
    }
}

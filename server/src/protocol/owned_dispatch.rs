//! Explicit bounded multi-method JMAP composition for already owned fixture mounts.
//! Does not open transports, credentials, sqlite files, or background workers.
use super::{DetachedMailWriteMount,DetachedBatchEmailMount,DetachedIdentityMount,DetachedImportMount,DetachedKeywordMount,
    DetachedSubmissionMount,batch_email::OwnedEmailChanges,email_import::AccountAppender,
    identity_set::IdentityCommands,keyword_mount::DetachedMutationMount,keyword_writer::KeywordRecoveryBackend,
    submission_set::AccountDelivery};
const METHODS:[&str;5]=["Email/set","Email/import","EmailSubmission/set","Identity/set","Mailbox/set"];
const MAX_MOUNTS:usize=25;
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
pub struct DetachedRoutes<'a>{mounts:Vec<&'a dyn DetachedMutationMount>}
impl<'a> DetachedRoutes<'a>{
    pub fn new()->Self{Self::default()}
    fn add(&mut self,mount:&'a dyn DetachedMutationMount)->Result<(),RouteError>{
        if self.mounts.len()>=MAX_MOUNTS{return Err(RouteError::TooMany);}
        if self.mounts.iter().any(|old| old.account()==mount.account()&&
            METHODS.into_iter().any(|m|old.accepts(m)&&mount.accepts(m))){
            return Err(RouteError::Duplicate);
        }
        self.mounts.push(mount);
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
        if self.mounts.len().saturating_add(3)>MAX_MOUNTS{return Err(RouteError::TooMany);}
        if writes.account()!=import.account()||writes.user()!=import.user()||writes.account()!=mailbox.account()||writes.user()!=mailbox.user(){return Err(RouteError::Duplicate);}
        if self.mounts.iter().any(|old|old.account()==writes.account()&&
            (old.accepts("Email/set")||old.accepts("Email/import")||old.accepts("Mailbox/set"))){
            return Err(RouteError::Duplicate);
        }
        self.mounts.push(writes);
        self.mounts.push(import);
        self.mounts.push(mailbox);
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
        self.mounts.iter().any(|m|m.account()==account&&m.write_blocked())
    }
    pub(super) fn find(&self,method:&str,account:&str)->Option<&'a dyn DetachedMutationMount>{
        self.mounts.iter().copied().find(|m|m.account()==account&&m.accepts(method))
    }
}

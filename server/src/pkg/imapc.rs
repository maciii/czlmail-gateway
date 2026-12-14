//! The gateway's IMAP4rev1 client. It reads every response into a generic value
//! tree (see [`Value`]) before interpreting it, so the extensions the gateway
//! depends on — CONDSTORE, QRESYNC (VANISHED), OBJECTID, X-GUID, X-GM-*, NOTIFY,
//! LIST-STATUS — work, and unknown data never breaks the connection.
//!
//! Commands run one at a time (`&mut Client`); a [`Closer`] closes the
//! connection from any task. Dropping a command's future mid-flight closes the
//! connection, since the stream position is then unknown.

/// Runs one exchange with the server: refuses a closed client, closes the
/// connection when the future is dropped mid-exchange or the client is closed
/// meanwhile, and closes it after errors that leave the stream unusable.
macro_rules! guarded {
    ($client:ident, $body:expr) => {{
        $client.check_open()?;
        let closed = $client.closed.clone();
        let guard = $crate::pkg::imapc::client::CloseOnDrop::arm(closed.clone());
        let res = tokio::select! {
            biased;
            () = closed.cancelled() => Err($crate::pkg::imapc::Error::Closed),
            r = $body => r,
        };
        guard.disarm();
        $client.settle(res)
    }};
}

mod client;
mod fetch;
mod mailbox;
mod ops;
mod uidset;
mod utf7;
mod wire;

#[cfg(test)]
mod tests;

pub use client::{
    Arg, Client, Closer, Error, HandleFn, OnCommandFn, Options, StatusError, TLS_IMPLICIT,
    TLS_NONE, TLS_STARTTLS, TlsMode, UnsolicitedFn, dial,
};
pub use fetch::{
    Address, BodyPart, Envelope, FetchOptions, Message, MessageFn, VanishedFn, parse_fetch,
};
pub use mailbox::{ListEntry, Mailbox, QResync, SelectOptions, Status, parse_status};
pub use ops::{AppendUid, CopyUid, STORE_ADD, STORE_REMOVE, STORE_REPLACE, WakeFn};
pub use uidset::{UidSet, UidSetError, parse_uid_set, range};
pub use utf7::{decode_mailbox, encode_mailbox};
pub use wire::{Kind, LiteralSink, Response, Value};

//! Connects tests to the Dovecot servers in `docker-compose.test.yml` and gives
//! them a raw IMAP line client. Test code only.
//!
//! The servers are found through environment variables; when one is not set the
//! test is skipped, so `cargo test` passes without Docker:
//!
//! - `GATEWAY_TEST_IMAP_ADDR`: full tier (CONDSTORE, QRESYNC, NOTIFY, ...), 127.0.0.1:1143
//! - `GATEWAY_TEST_IMAP_BASIC_ADDR`: fallback tier (no CONDSTORE / QRESYNC / NOTIFY), 127.0.0.1:1144
//!
//! Every test should use its own user from [`Server::new_user`]: Dovecot accepts
//! any user name with the password "test" and gives it an empty mailbox, so
//! tests never share state. The fixed users alice and bob exist for manual
//! checks. Helpers panic on failure, like a failing test.

mod mailbox;
mod raw;
mod server;

#[cfg(test)]
mod tests;

pub use mailbox::{Mailbox, sample, sample_from};
pub use raw::{Raw, Reply, dial_raw};
pub use server::{
    ALICE, ALICE_PASSWORD, BOB, BOB_PASSWORD, DEFAULT_PASSWORD, ENV_IMAP_ADDR, ENV_IMAP_BASIC_ADDR,
    Server, User, dovecot, dovecot_basic,
};

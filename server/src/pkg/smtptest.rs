//! Points tests at the Mailpit SMTP sink in `docker-compose.test.yml`, reads
//! back what was delivered through its HTTP API, and runs a scripted SMTP
//! server for replies Mailpit never gives. Test code only.
//!
//! - `GATEWAY_TEST_SMTP_ADDR`: SMTP submission, any credentials accepted, 127.0.0.1:1025
//! - `GATEWAY_TEST_MAILPIT_URL`: Mailpit API, http://127.0.0.1:8025
//!
//! Mailpit is shared by every test, so send each test's mail to its own
//! recipient ([`unique_address`]) and look it up by that address. Helpers
//! panic on failure, like a failing test.

mod fake;
mod mailpit;

pub use fake::{Fake, FakeMessage, ReplyFn, new_fake};
pub use mailpit::{
    Address, ENV_MAILPIT_URL, ENV_SMTP_ADDR, Mailpit, Message, mailpit, unique_address,
};

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

/// Environment variables naming the test servers.
pub const ENV_IMAP_ADDR: &str = "GATEWAY_TEST_IMAP_ADDR";
pub const ENV_IMAP_BASIC_ADDR: &str = "GATEWAY_TEST_IMAP_BASIC_ADDR";

/// Fixed users from testdata/dovecot/users. Any other name signs in with
/// [`DEFAULT_PASSWORD`].
pub const ALICE: &str = "alice";
pub const ALICE_PASSWORD: &str = "alice-pass";
pub const BOB: &str = "bob";
pub const BOB_PASSWORD: &str = "bob-pass";
pub const DEFAULT_PASSWORD: &str = "test";

/// One Dovecot instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub addr: String,
    /// True for the fallback tier, which does not advertise CONDSTORE, QRESYNC
    /// or NOTIFY. Dovecot still honours CONDSTORE when a client asks for it
    /// anyway, so gateways must decide by the advertised capabilities.
    pub basic: bool,
}

/// The full-tier server, or `None` (the test should return: skipped) when
/// [`ENV_IMAP_ADDR`] is unset.
pub fn dovecot() -> Option<Server> {
    from_env(ENV_IMAP_ADDR, false)
}

/// The fallback-tier server, or `None` when [`ENV_IMAP_BASIC_ADDR`] is unset.
pub fn dovecot_basic() -> Option<Server> {
    from_env(ENV_IMAP_BASIC_ADDR, true)
}

fn from_env(name: &str, basic: bool) -> Option<Server> {
    let addr = std::env::var(name).unwrap_or_default().trim().to_owned();
    if addr.is_empty() {
        eprintln!("{name} not set; start docker-compose.test.yml to run this test");
        return None;
    }
    Some(Server { addr, basic })
}

/// A mailbox on a [`Server`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub server: Server,
    pub name: String,
    pub password: String,
}

impl Server {
    /// A user nobody else uses, with an empty mailbox (INBOX, Drafts, Sent,
    /// Trash, Junk, Archive).
    pub fn new_user(&self) -> User {
        let name = format!(
            "t{}{}",
            chrono::Utc::now().format("%m%d%H%M%S"),
            rand_hex(6)
        );
        User {
            server: self.clone(),
            name,
            password: DEFAULT_PASSWORD.to_owned(),
        }
    }

    /// A user with known credentials, such as [`ALICE`].
    pub fn user(&self, name: &str, password: &str) -> User {
        User {
            server: self.clone(),
            name: name.to_owned(),
            password: password.to_owned(),
        }
    }
}

/// `n` random bytes as hex. Uniqueness, not secrecy: the std hasher is
/// randomly keyed per process, and a counter separates calls.
pub(super) fn rand_hex(n: usize) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut out = String::with_capacity(n * 2);
    while out.len() < n * 2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out.truncate(n * 2);
    out
}

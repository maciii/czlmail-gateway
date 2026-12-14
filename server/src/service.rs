//! Business logic and data access, ported from Go `service/*`.

pub mod account_rows;
pub mod accounts;
pub mod accounts_login;
pub mod accounts_session;
pub mod accounts_setup;
pub mod accounts_users;
pub mod app_passwords;
pub mod audit;
pub mod audit_mask;
pub mod basic_auth;
pub mod errors;
pub mod invalidation;
pub mod jmap_accounts;
pub mod mail;
pub mod mailindex;
pub mod masterkey;
pub mod metrics;
pub mod oauth;
pub mod oauth_apps;
pub mod oauth_flow;
pub mod oauth_tokens;
pub mod overview;
pub mod password;
pub mod publicid;
pub mod push_store;
pub mod ratelimit;
pub mod settings;
pub mod submission;
pub mod system;
pub mod upstream;
pub mod upstream_cards;
pub mod upstream_manager;
pub mod upstreams;

#[cfg(test)]
mod auth_test;
#[cfg(test)]
mod cpu_bound_test;
#[cfg(test)]
mod oauth_flow_test;
#[cfg(test)]
mod push_store_test;
#[cfg(test)]
mod upstreams_test;

/// Inputs at least this large are hashed, encoded or parsed on the blocking pool.
/// At the roughly 1 GB/s these run at, 64 KiB takes tens of microseconds, about what
/// the hop to another thread costs; smaller inputs run in place, larger ones (up to
/// the 50 MB upload and 64 MB parse limits) would stall a runtime worker for tens of
/// milliseconds.
pub(crate) const OFFLOAD_MIN: usize = 64 << 10;

/// Runs CPU work over an input of `len` bytes: in place when it is small, else on the
/// blocking pool. The error is the work having panicked.
pub(crate) async fn cpu_bound<T, F>(len: usize, f: F) -> Result<T, tokio::task::JoinError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    if len < OFFLOAD_MIN {
        return Ok(f());
    }
    tokio::task::spawn_blocking(f).await
}

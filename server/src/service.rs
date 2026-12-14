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
mod oauth_flow_test;
#[cfg(test)]
mod push_store_test;
#[cfg(test)]
mod upstreams_test;

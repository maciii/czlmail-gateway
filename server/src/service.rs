//! Business logic and data access, ported from Go `service/*`.

pub mod audit;
pub mod audit_mask;
pub mod errors;
pub mod invalidation;
pub mod mailindex;
pub mod masterkey;
pub mod metrics;
pub mod oauth;
pub mod password;
pub mod publicid;
pub mod ratelimit;
pub mod settings;
pub mod submission;
pub mod upstream;

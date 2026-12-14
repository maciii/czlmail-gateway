//! czlmail-gateway: self-hosted JMAP gateway. Module layout mirrors the Go
//! packages this crate was ported from; `main.rs` only assembles.
pub mod config;
pub mod cron;
pub mod database;
pub mod handler;
pub mod initapp;
pub mod middleware;
pub mod model;
pub mod pkg;
pub mod router;
pub mod service;

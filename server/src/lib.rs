//! czlmail-gateway: self-hosted JMAP gateway. The library holds every layer (config,
//! database, handlers, services, shared `pkg` libraries); `main.rs` only assembles.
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

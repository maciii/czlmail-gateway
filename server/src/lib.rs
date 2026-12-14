//! Native gateway components. No HTTP listener or migration is installed yet.
pub mod mailindex;

#[cfg(feature = "offline-protocol")]
pub mod protocol;

#[cfg(feature = "offline-protocol")]
pub mod startup;

#[cfg(feature = "offline-protocol")]
pub mod legacy_boot;

#[cfg(feature = "offline-protocol")]
pub mod gateway_host;

#[cfg(feature = "offline-protocol")]
pub mod legacy_rotation;

#[cfg(feature = "offline-protocol")]
pub mod admin_web;

#[cfg(feature = "offline-protocol")]
pub mod uploads;

#[cfg(feature = "offline-protocol")]
pub mod maintenance;

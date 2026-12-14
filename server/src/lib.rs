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
pub mod trusted_transport;

#[cfg(feature = "socket-host")]
mod http1_wire;
#[cfg(feature = "socket-host")]
pub mod server_transport;

#[cfg(feature = "offline-protocol")]
pub mod legacy_schema;
#[cfg(feature = "legacy-keyring")]
pub mod go_keyring;
#[cfg(feature = "legacy-keyring")]
pub mod runtime_boot;

#[cfg(feature = "provider-source")]
pub mod native_provider;
#[cfg(feature = "provider-source")]
pub mod native_fleet;

#[cfg(feature = "offline-protocol")]
pub mod legacy_rotation;

#[cfg(feature = "offline-protocol")]
pub mod admin_web;

#[cfg(feature = "offline-protocol")]
pub mod uploads;

#[cfg(feature = "offline-protocol")]
pub mod maintenance;

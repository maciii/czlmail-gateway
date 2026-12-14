//! Native gateway components. No HTTP listener or migration is installed yet.
pub mod mailindex;

#[cfg(feature = "offline-protocol")]
pub mod protocol;

#[cfg(feature = "offline-protocol")]
pub mod startup;

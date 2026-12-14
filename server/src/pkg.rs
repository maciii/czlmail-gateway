//! Shared libraries, ported from Go `pkg/*`.

pub mod crypto;
pub mod imapc;
pub mod jmapserver;
pub mod netx;

#[cfg(any(test, feature = "test-support"))]
pub mod imaptest;
#[cfg(feature = "test-support")]
pub mod oauthtest;
#[cfg(any(test, feature = "test-support"))]
pub mod smtptest;

use std::sync::Arc;

use sqlx::SqlitePool;

use crate::middleware::ClientIpFn;
use crate::pkg::crypto::Keyring;
use crate::service::accounts::Accounts;
use crate::service::audit::Audit;
use crate::service::basic_auth::BasicAuthenticator;
use crate::service::errors::Error;
use crate::service::invalidation::Invalidations;
use crate::service::ratelimit::RateLimiter;
use crate::service::settings::Settings;

/// The user, session and credential side of the gateway.
pub struct Auth {
    pub settings: Arc<Settings>,
    pub accounts: Arc<Accounts>,
    pub audit: Arc<Audit>,
    pub invalidations: Arc<Invalidations>,
    /// Authenticates JMAP requests; subscribe to `invalidations` to drop the
    /// EventSource connections of users whose credentials were revoked.
    pub basic: Arc<BasicAuthenticator>,
}

impl Auth {
    /// Admin sign-in and JMAP Basic share one rate limiter, so failures at either count
    /// against the same username and IP.
    pub(super) async fn new(
        db: &SqlitePool,
        ring: &Arc<Keyring>,
        client_ip: ClientIpFn,
    ) -> Result<Self, Error> {
        let settings = Arc::new(Settings::load(db.clone(), Some(Arc::clone(ring))).await?);
        let limiter = Arc::new(RateLimiter::new());
        let inval = Arc::new(Invalidations::new());
        let accounts = Arc::new(Accounts::new(
            db.clone(),
            Arc::clone(&settings),
            Arc::clone(&limiter),
            Arc::clone(&inval),
        ));
        let basic = Arc::new(BasicAuthenticator::new(
            db.clone(),
            limiter,
            &inval,
            client_ip,
        ));
        Ok(Self {
            settings,
            accounts,
            audit: Arc::new(Audit::new(db.clone())),
            invalidations: inval,
            basic,
        })
    }
}

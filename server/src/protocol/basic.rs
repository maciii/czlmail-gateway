//! Basic request shape for the offline JMAP application. No listener or
//! default admission policy. Use only with a trusted admission adapter.
use super::{
    AppPasswordError, AppPasswords, Authenticator, Identity, app_password::normalized_username,
};
use headers::{Authorization, HeaderMapExt, authorization::Basic};
use http::{Extensions, Request, header::AUTHORIZATION};

pub enum Admission<Permit> {
    Allow(Permit),
    Reject,
    RetryAfter(u32),
}
#[derive(Clone, Copy)]
pub enum VerificationOutcome {
    Accepted,
    Denied,
    StoreFailure,
    VerifierFailure,
}
/// External policy owns rate, verified client-IP metadata and resource
/// permits. Do not read IP assertions directly from headers in this port.
pub trait BasicAdmission {
    /// An adapter may hold a scoped resource permit until verification returns.
    type Permit;
    fn admit(
        &self,
        verified_transport_context: &Extensions,
        username: &str,
    ) -> Admission<Self::Permit>;
    /// Consume the permit once; a store failure is not a credential denial.
    fn settle(&self, _permit: Self::Permit, _outcome: VerificationOutcome) {}
}
pub struct BasicAuthenticator<P> {
    policy: P,
}
impl<P: BasicAdmission> BasicAuthenticator<P> {
    pub fn new(policy: P) -> Self {
        Self { policy }
    }
}
const MAX_USER: usize = 254;
const MAX_PASSWORD: usize = 256;
const MAX_HEADER: usize = 6 + 4 * (MAX_USER + 1 + MAX_PASSWORD).div_ceil(3);

impl<P: BasicAdmission> Authenticator for BasicAuthenticator<P> {
    fn authenticate(&self, request: &Request<Vec<u8>>, passwords: AppPasswords<'_>) -> Identity {
        let Some(value) = request.headers().get(AUTHORIZATION) else {
            return Identity::Rejected;
        };
        let bytes = value.as_bytes();
        // The typed parser supports extra spaces after the scheme; Go's
        // Request.BasicAuth does not. Bound physical allocation before parsing.
        if bytes.len() > MAX_HEADER || bytes.get(6).is_none_or(|b| *b == b' ') {
            return Identity::Rejected;
        }
        let Some(parsed) = request.headers().typed_get::<Authorization<Basic>>() else {
            return Identity::Rejected;
        };
        let (username, password) = (parsed.username(), parsed.password());
        if username.is_empty()
            || username.len() > MAX_USER
            || password.is_empty()
            || password.len() > MAX_PASSWORD
        {
            return Identity::Rejected;
        }
        let permit = match self
            .policy
            .admit(request.extensions(), &normalized_username(username))
        {
            Admission::Allow(permit) => permit,
            Admission::Reject => return Identity::Rejected,
            Admission::RetryAfter(seconds) => return Identity::Throttled(seconds),
        };
        let (identity, outcome) = match passwords.verify(username, password) {
            Ok(Some(credential)) => (
                Identity::VerifiedApp(credential),
                VerificationOutcome::Accepted,
            ),
            Ok(None) => (Identity::Rejected, VerificationOutcome::Denied),
            Err(AppPasswordError::Store) => (Identity::Rejected, VerificationOutcome::StoreFailure),
            Err(AppPasswordError::Budget) => {
                (Identity::Rejected, VerificationOutcome::VerifierFailure)
            }
        };
        self.policy.settle(permit, outcome);
        identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn auth_reports_read_failure_to_the_admission_port() {
        struct Local(Cell<Option<VerificationOutcome>>);
        impl BasicAdmission for Local {
            type Permit = ();
            fn admit(&self, _: &Extensions, _: &str) -> Admission<()> {
                Admission::Allow(())
            }
            fn settle(&self, _: (), outcome: VerificationOutcome) {
                self.0.set(Some(outcome));
            }
        }
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let first = BasicAuthenticator::new(Local(Cell::new(None)));
        let mut request = Request::get("/jmap/session").body(vec![]).unwrap();
        request.headers_mut().typed_insert(Authorization::basic(
            "one@example.invalid",
            "czl_abcdefgh_abcdefghijklmnopqrstuvwxyz234567",
        ));
        assert!(matches!(
            first.authenticate(
                &request,
                AppPasswords::new(&db, &super::super::HashBudget::default())
            ),
            Identity::Rejected
        ));
        assert!(matches!(
            first.policy.0.get(),
            Some(VerificationOutcome::StoreFailure)
        ));
    }
}

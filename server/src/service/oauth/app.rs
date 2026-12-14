use chrono::{DateTime, TimeDelta, Utc};

use super::token;

/// How long before a client secret expires that the admin is reminded to
/// rotate it (Microsoft Entra secrets last at most 24 months).
pub const SECRET_WARN_BEFORE: TimeDelta = TimeDelta::days(30);

/// Where a client secret stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretState {
    /// No expiry date recorded.
    Unknown,
    Ok,
    /// Within [`SECRET_WARN_BEFORE`].
    Expiring,
    Expired,
}

impl SecretState {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretState::Unknown => "unknown",
            SecretState::Ok => "ok",
            SecretState::Expiring => "expiring",
            SecretState::Expired => "expired",
        }
    }
}

impl std::fmt::Display for SecretState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tells where a client secret expiring at `exp` (None: unknown) stands at `now`.
pub fn secret_state_at(exp: Option<DateTime<Utc>>, now: DateTime<Utc>) -> SecretState {
    let Some(exp) = exp.filter(|e| *e != token::go_zero_time()) else {
        return SecretState::Unknown;
    };
    if now >= exp {
        SecretState::Expired
    } else if exp - now <= SECRET_WARN_BEFORE {
        SecretState::Expiring
    } else {
        SecretState::Ok
    }
}

/// The state parameter of admin consent links. The answer comes back to the
/// provider's callback with admin_consent=True or error=... and no code; the
/// callback tells it from the sign-in flow by this state.
pub const ADMIN_CONSENT_STATE: &str = "admin-consent";

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn test_secret_state_at() {
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();
        let at = |d: TimeDelta| Some(now + d);
        let cases = [
            (None, SecretState::Unknown),
            (at(TimeDelta::days(180)), SecretState::Ok),
            (
                at(TimeDelta::days(30) + TimeDelta::seconds(1)),
                SecretState::Ok,
            ),
            (at(TimeDelta::days(30)), SecretState::Expiring),
            (at(TimeDelta::hours(1)), SecretState::Expiring),
            (at(TimeDelta::zero()), SecretState::Expired),
            (at(TimeDelta::hours(-24)), SecretState::Expired),
        ];
        for (exp, want) in cases {
            assert_eq!(secret_state_at(exp, now), want, "expiry {exp:?}");
        }
    }
}

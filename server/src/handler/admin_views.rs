//! What the admin API shows of the database rows: public ids only.

use serde::Serialize;
use serde_json::value::RawValue;

use super::admin::rfc3339;
use crate::model::{AppPassword, AuditLog, GoTime, User};
use crate::service::app_passwords::display_prefix;

fn time(t: Option<GoTime>) -> String {
    rfc3339(&t.unwrap_or_else(GoTime::zero).0)
}

#[derive(Debug, Serialize)]
pub struct UserView {
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub disabled: bool,
    #[serde(rename = "lastLoginAt")]
    pub last_login_at: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

impl From<&User> for UserView {
    fn from(u: &User) -> Self {
        Self {
            id: u.public_id.clone(),
            email: u.email.clone(),
            name: u.name.clone(),
            role: u.role.clone(),
            disabled: u.disabled,
            last_login_at: u.last_login_at.map(|t| rfc3339(&t.0)),
            created_at: time(u.created_at),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AppPasswordView {
    pub id: String,
    pub name: String,
    /// czl_<prefix>_, to tell devices apart.
    pub prefix: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "lastUsedAt")]
    pub last_used_at: Option<String>,
    #[serde(rename = "lastUsedIp")]
    pub last_used_ip: String,
}

impl From<&AppPassword> for AppPasswordView {
    fn from(a: &AppPassword) -> Self {
        Self {
            id: a.public_id.clone(),
            name: a.name.clone(),
            prefix: display_prefix(&a.prefix),
            created_at: time(a.created_at),
            last_used_at: a.last_used_at.map(|t| rfc3339(&t.0)),
            last_used_ip: a.last_used_ip.clone().unwrap_or_default(),
        }
    }
}

/// The only response that ever carries the full password.
#[derive(Debug, Serialize)]
pub struct CreatedAppPasswordView {
    #[serde(flatten)]
    pub view: AppPasswordView,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AuditView {
    pub id: String,
    #[serde(rename = "actorId")]
    pub actor_id: String,
    #[serde(rename = "actorEmail")]
    pub actor_email: String,
    pub method: String,
    pub path: String,
    pub params: Box<RawValue>,
    pub status: i64,
    pub code: i64,
    pub msg: String,
    pub ip: String,
    #[serde(rename = "traceId")]
    pub trace_id: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

/// The stored params: JSON as is, a truncated summary (not JSON) as a string.
fn audit_params(p: &str) -> Box<RawValue> {
    let raw = if p.is_empty() {
        "{}".to_owned()
    } else if serde_json::from_str::<&RawValue>(p).is_ok() {
        p.to_owned()
    } else {
        serde_json::to_string(p).unwrap_or_else(|_| "{}".to_owned())
    };
    RawValue::from_string(raw).unwrap_or_else(|_| RawValue::NULL.to_owned())
}

impl From<&AuditLog> for AuditView {
    fn from(a: &AuditLog) -> Self {
        Self {
            id: a.public_id.clone(),
            actor_id: a.actor_id.clone().unwrap_or_default(),
            actor_email: a.actor_email.clone().unwrap_or_default(),
            method: a.method.clone(),
            path: a.path.clone(),
            params: audit_params(a.params.as_deref().unwrap_or_default()),
            status: a.status,
            code: a.code,
            msg: a.msg.clone().unwrap_or_default(),
            ip: a.ip.clone().unwrap_or_default(),
            trace_id: a.trace_id.clone().unwrap_or_default(),
            created_at: time(a.created_at),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_params_forms() {
        assert_eq!(audit_params("").get(), "{}");
        assert_eq!(audit_params(r#"{"a":"***"}"#).get(), r#"{"a":"***"}"#);
        assert_eq!(audit_params(r#"{"a":"x…"#).get(), r#""{\"a\":\"x…""#);
    }

    #[test]
    fn times_are_rfc3339_seconds() {
        let t = GoTime::parse("2026-12-01 08:09:10.123456+08:00").unwrap();
        assert_eq!(rfc3339(&t.0), "2026-12-01T00:09:10Z");
        assert_eq!(time(None), "0001-01-01T00:00:00Z");
    }
}

//! Validation of admin API input shared by several handlers.

use serde::Deserialize;

use super::admin::{Error, null_default};
use crate::model::{PROXY_CUSTOM, PROXY_FOLLOW, PROXY_NONE, ROLE_ADMIN, ROLE_USER};
use crate::pkg::netx;
use crate::service::accounts::{NewUser, normalize_email};
use crate::service::oauth_flow::ProxyInput;

pub const MIN_PASSWORD_LEN: usize = 10;
pub const MAX_PASSWORD_LEN: usize = 256;
pub const MAX_NAME_LEN: usize = 64;
/// Passwords of upstreams and proxies.
pub const MAX_SECRET_LEN: usize = 1024;

/// A lower-cased plain address (`local@domain`, no display name, comment or quotes).
pub fn valid_email(raw: &str) -> Result<String, Error> {
    let e = normalize_email(raw);
    if e.len() < 3 || e.len() > 254 || !is_addr_spec(&e) {
        return Err(Error::InvalidEmail);
    }
    Ok(e)
}

/// Whether `s` is a bare RFC 5322 addr-spec as Go's `net/mail` parses it back
/// unchanged: the local part is atext and dots (dots anywhere), the domain a
/// dot-atom.
fn is_addr_spec(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let atext = |c: char| c == '.' || is_atext(c);
    !local.is_empty()
        && local.chars().all(atext)
        && !domain.is_empty()
        && domain.chars().all(atext)
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

fn is_atext(c: char) -> bool {
    if !c.is_ascii() {
        return true;
    }
    c.is_ascii_graphic() && !"()<>@,;:\\\".[]".contains(c)
}

/// 10 to 256 characters.
pub fn valid_password(p: &str) -> Result<String, Error> {
    let n = p.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&n) {
        return Err(Error::InvalidPassword);
    }
    Ok(p.to_owned())
}

/// Trims the name; an empty name falls back to `fallback` (if any).
pub fn valid_name(raw: &str, fallback: &str) -> Result<String, Error> {
    let mut n = raw.trim();
    if n.is_empty() {
        n = fallback;
    }
    if n.is_empty() || n.chars().count() > MAX_NAME_LEN {
        return Err(Error::InvalidName);
    }
    Ok(n.to_owned())
}

/// admin or user.
pub fn valid_role(r: &str) -> Result<String, Error> {
    if r != ROLE_ADMIN && r != ROLE_USER {
        return Err(Error::InvalidRole);
    }
    Ok(r.to_owned())
}

fn local_part(email: &str) -> &str {
    email.split_once('@').map_or(email, |(l, _)| l)
}

/// Validates the fields shared by setup, registration and user creation.
pub fn validate_signup(
    email: &str,
    name: &str,
    password: &str,
    role: &str,
) -> Result<NewUser, Error> {
    let email = valid_email(email)?;
    let name = valid_name(name, local_part(&email))?;
    let password = valid_password(password)?;
    Ok(NewUser {
        email,
        name,
        password,
        role: role.to_owned(),
    })
}

/// A proxy choice in a request body.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyBody {
    #[serde(default, deserialize_with = "null_default")]
    pub mode: String,
    #[serde(default, deserialize_with = "null_default")]
    pub url: String,
    #[serde(default)]
    pub password: Option<String>,
}

pub fn valid_proxy(p: &ProxyBody) -> Result<ProxyInput, Error> {
    match p.mode.as_str() {
        PROXY_FOLLOW | PROXY_NONE => {}
        PROXY_CUSTOM => {
            netx::parse_proxy_url(&p.url).map_err(|_| Error::InvalidProxy)?;
        }
        _ => return Err(Error::InvalidProxy),
    }
    if p.password
        .as_ref()
        .is_some_and(|pw| pw.len() > MAX_SECRET_LEN)
    {
        return Err(Error::InvalidProxy);
    }
    Ok(ProxyInput {
        mode: p.mode.clone(),
        url: p.url.trim().to_owned(),
        password: empty_is_keep(p.password.as_deref()),
    })
}

/// A missing or empty secret keeps the stored one.
pub fn empty_is_keep(p: Option<&str>) -> Option<String> {
    p.filter(|s| !s.is_empty()).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails() {
        assert_eq!(
            valid_email(" Owner@Example.com ").unwrap(),
            "owner@example.com"
        );
        for ok in [
            "a@b",
            "john..doe@example.com",
            "x+tag@example.com",
            "用户@例子.cn",
        ] {
            assert!(valid_email(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "ab",
            "a",
            "no-at",
            "a@b@c",
            "@example.com",
            "a@",
            "a@.example.com",
            "a@example..com",
            "a@example.com.",
            "Name <a@example.com>",
            "<a@example.com>",
            "\"a\"@example.com",
            "a b@example.com",
            "a@[192.0.2.1]",
        ] {
            assert!(
                matches!(valid_email(bad), Err(Error::InvalidEmail)),
                "{bad}"
            );
        }
        let long = format!("{}@example.com", "a".repeat(250));
        assert!(valid_email(&long).is_err());
    }

    #[test]
    fn passwords_names_roles() {
        assert!(valid_password("123456789").is_err());
        assert!(valid_password("1234567890").is_ok());
        assert!(valid_password("密码密码密码密码密码").is_ok());
        assert!(valid_password(&"x".repeat(257)).is_err());
        assert_eq!(valid_name("  Bob ", "x").unwrap(), "Bob");
        assert_eq!(valid_name(" ", "fallback").unwrap(), "fallback");
        assert!(valid_name("", "").is_err());
        assert!(valid_name(&"n".repeat(65), "").is_err());
        assert!(valid_role("admin").is_ok());
        assert!(valid_role("user").is_ok());
        assert!(valid_role("owner").is_err());
    }

    #[test]
    fn signup_name_defaults_to_local_part() {
        let nu = validate_signup("Bob@Example.com", "", "correct horse battery", "").unwrap();
        assert_eq!(nu.email, "bob@example.com");
        assert_eq!(nu.name, "Bob".to_lowercase());
    }

    #[test]
    fn proxies() {
        let p = |mode: &str, url: &str| ProxyBody {
            mode: mode.into(),
            url: url.into(),
            password: Some(String::new()),
        };
        assert_eq!(valid_proxy(&p("follow", "")).unwrap().password, None);
        assert!(valid_proxy(&p("none", "")).is_ok());
        assert!(valid_proxy(&p("custom", "socks5://proxy.example.com:1080")).is_ok());
        assert!(matches!(
            valid_proxy(&p("custom", "")),
            Err(Error::InvalidProxy)
        ));
        assert!(matches!(
            valid_proxy(&p("other", "")),
            Err(Error::InvalidProxy)
        ));
    }
}

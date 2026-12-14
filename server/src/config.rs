//! Reads the settings the gateway needs before it can open its database.
//!
//! Only startup settings live in environment variables: the master key, the public base
//! URL, the listen address, the data directory, the trusted proxies and TZ. Everything
//! else (OAuth apps, proxies, intervals, limits) is stored in the database and edited in
//! the admin.

use std::net::SocketAddr;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use http::HeaderMap;
use rust_web_utils::iputil::TrustedProxies;
use serde::Serialize;

pub const ENV_MASTER_KEY: &str = "GATEWAY_MASTER_KEY";
pub const ENV_BASE_URL: &str = "GATEWAY_BASE_URL";
pub const ENV_LISTEN: &str = "GATEWAY_LISTEN";
pub const ENV_DATA_DIR: &str = "GATEWAY_DATA_DIR";
pub const ENV_TRUSTED_PROXIES: &str = "GATEWAY_TRUSTED_PROXIES";
pub const ENV_WEB_DIR: &str = "GATEWAY_WEB_DIR";

/// Length of the decoded master key in bytes.
pub const MASTER_KEY_SIZE: usize = 32;

/// A startup variable that is missing or invalid. Messages name the variable and never
/// include its value.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0} is required: 32 random bytes in base64 (openssl rand -base64 32)")]
    MasterKeyMissing(String),
    #[error("{0} is not valid base64")]
    MasterKeyBase64(String),
    #[error("{name} must decode to {MASTER_KEY_SIZE} bytes, got {len}")]
    MasterKeyLength { name: String, len: usize },
    #[error("{ENV_BASE_URL} is required, e.g. https://mail-gw.example.com")]
    BaseUrlMissing,
    #[error("{ENV_BASE_URL} is not an absolute URL")]
    BaseUrlNotAbsolute,
    #[error("{ENV_BASE_URL} must use https (http is allowed only for localhost)")]
    BaseUrlInsecure,
    #[error("{ENV_BASE_URL} must not have a query or fragment")]
    BaseUrlQuery,
    #[error("{ENV_TRUSTED_PROXIES} must look like X-Real-IP@172.16.0.0/12,10.0.0.0/8")]
    TrustedProxiesFormat,
    #[error("{ENV_TRUSTED_PROXIES}: {0}")]
    TrustedProxies(#[from] rust_web_utils::iputil::Error),
    /// Every problem found, so one start reports them all.
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))]
    Multiple(Vec<Error>),
}

/// The startup settings.
#[derive(Clone)]
pub struct Config {
    /// Encrypts the secrets stored in the database. Never logged.
    pub master_key: [u8; MASTER_KEY_SIZE],
    /// Public origin of the gateway without a trailing slash, used for Session URLs and
    /// OAuth redirect URIs.
    pub base_url: String,
    /// HTTP listen address, Go style (`:8080` listens on every interface).
    pub listen: String,
    /// Holds gateway.sqlite, the per-upstream databases and temporary blobs.
    pub data_dir: String,
    /// The admin web build (web/out), served under /admin/.
    pub web_dir: String,
    /// Decides which forwarding headers are trusted for the client IP; `None` when no
    /// proxy is trusted. Use [`Config::client_ip`] rather than reading it directly.
    pub proxies: Option<TrustedProxies>,
    trusted_proxies: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("base_url", &self.base_url)
            .field("listen", &self.listen)
            .field("data_dir", &self.data_dir)
            .field("web_dir", &self.web_dir)
            .field("trusted_proxies", &self.trusted_proxies)
            .finish_non_exhaustive()
    }
}

/// A startup variable as the admin's system page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvVar {
    pub name: &'static str,
    pub value: String,
    /// `value` is only "set".
    pub secret: bool,
}

impl Config {
    /// Reads and validates the process environment.
    pub fn load() -> Result<Self, Error> {
        Self::load_from(|k| std::env::var(k).ok())
    }

    /// Reads and validates the variables `getenv` returns.
    pub fn load_from(getenv: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let get = |k: &str| getenv(k).unwrap_or_default();
        let mut errs = Vec::new();

        let key = parse_master_key(ENV_MASTER_KEY, &get(ENV_MASTER_KEY))
            .map_err(|e| errs.push(e))
            .ok();
        let base = parse_base_url(&get(ENV_BASE_URL))
            .map_err(|e| errs.push(e))
            .ok();
        let proxies = parse_trusted_proxies(&get(ENV_TRUSTED_PROXIES))
            .map_err(|e| errs.push(e))
            .ok();
        let (Some(master_key), Some(base_url), Some(proxies)) = (key, base, proxies) else {
            return Err(if errs.len() == 1 {
                errs.remove(0)
            } else {
                Error::Multiple(errs)
            });
        };

        Ok(Self {
            master_key,
            base_url,
            listen: or_default(&get(ENV_LISTEN), ":8080"),
            data_dir: or_default(&get(ENV_DATA_DIR), "/data"),
            web_dir: or_default(&get(ENV_WEB_DIR), "web/out"),
            proxies,
            trusted_proxies: get(ENV_TRUSTED_PROXIES).trim().to_owned(),
        })
    }

    /// The client address for security decisions (login limits, audit). Without
    /// trusted proxies it is the direct peer; forwarding headers are ignored.
    pub fn client_ip(&self, headers: &HeaderMap, remote: SocketAddr) -> String {
        match &self.proxies {
            Some(p) => p.client_ip(headers, remote.ip()).to_string(),
            None => remote.ip().to_string(),
        }
    }

    /// The startup variables for the admin's system page, with the master key reduced
    /// to "set".
    pub fn public_env(&self) -> Vec<EnvVar> {
        let var = |name, value: &str| EnvVar {
            name,
            value: value.to_owned(),
            secret: false,
        };
        vec![
            EnvVar {
                name: ENV_MASTER_KEY,
                value: "set".to_owned(),
                secret: true,
            },
            var(ENV_BASE_URL, &self.base_url),
            var(ENV_LISTEN, &self.listen),
            var(ENV_DATA_DIR, &self.data_dir),
            var(ENV_WEB_DIR, &self.web_dir),
            var(ENV_TRUSTED_PROXIES, &self.trusted_proxies),
        ]
    }

    /// Whether admin cookies get the Secure flag: always, unless the gateway is served
    /// over http://localhost for development.
    pub fn secure_cookies(&self) -> bool {
        self.base_url.starts_with("https://")
    }
}

/// Lenient like Go's decoders: padding as written, trailing bits not checked.
const fn lenient(alphabet: &alphabet::Alphabet, padding: DecodePaddingMode) -> GeneralPurpose {
    GeneralPurpose::new(
        alphabet,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(padding),
    )
}
const STD_PADDED: GeneralPurpose =
    lenient(&alphabet::STANDARD, DecodePaddingMode::RequireCanonical);
const RAW_URL: GeneralPurpose = lenient(&alphabet::URL_SAFE, DecodePaddingMode::RequireNone);

/// Decodes a base64 master key read from the variable `name`.
pub fn parse_master_key(name: &str, raw: &str) -> Result<[u8; MASTER_KEY_SIZE], Error> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(Error::MasterKeyMissing(name.to_owned()));
    }
    let key = STD_PADDED
        .decode(raw)
        .or_else(|_| RAW_URL.decode(raw))
        .map_err(|_| Error::MasterKeyBase64(name.to_owned()))?;
    let len = key.len();
    key.try_into().map_err(|_| Error::MasterKeyLength {
        name: name.to_owned(),
        len,
    })
}

fn parse_base_url(raw: &str) -> Result<String, Error> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(Error::BaseUrlMissing);
    }
    let u = url::Url::parse(raw).map_err(|_| Error::BaseUrlNotAbsolute)?;
    let Some(host) = u.host_str().filter(|h| !h.is_empty()) else {
        return Err(Error::BaseUrlNotAbsolute);
    };
    // OAuth providers only accept https redirect URIs, plus http://localhost.
    if u.scheme() != "https" && !(u.scheme() == "http" && is_local_host(host)) {
        return Err(Error::BaseUrlInsecure);
    }
    if u.query().is_some_and(|q| !q.is_empty()) || u.fragment().is_some_and(|f| !f.is_empty()) {
        return Err(Error::BaseUrlQuery);
    }
    // As Go's url.String() writes it back: the scheme lower-cased, the rest as written.
    let rest = raw.get(u.scheme().len()..).unwrap_or_default();
    Ok(format!("{}{rest}", u.scheme())
        .trim_end_matches('/')
        .to_owned())
}

fn is_local_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Reads `Header@cidr,cidr`. An empty value trusts no proxy, so the client IP is the
/// direct peer.
fn parse_trusted_proxies(raw: &str) -> Result<Option<TrustedProxies>, Error> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let Some((header, list)) = raw.split_once('@') else {
        return Err(Error::TrustedProxiesFormat);
    };
    if header.trim().is_empty() || list.trim().is_empty() {
        return Err(Error::TrustedProxiesFormat);
    }
    let cidrs = list.split(',').map(str::trim).filter(|c| !c.is_empty());
    Ok(Some(TrustedProxies::new(header.trim(), cidrs)?))
}

fn or_default(v: &str, def: &str) -> String {
    match v.trim() {
        "" => def.to_owned(),
        v => v.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use base64::engine::general_purpose::STANDARD;

    use super::*;

    fn good_key() -> String {
        STANDARD.encode([0u8; MASTER_KEY_SIZE])
    }

    fn load(m: &[(&str, &str)]) -> Result<Config, Error> {
        let m: HashMap<String, String> = m
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::load_from(|k| m.get(k).cloned())
    }

    #[test]
    fn load_defaults() {
        let key = good_key();
        let cfg = load(&[
            (ENV_MASTER_KEY, &key),
            (ENV_BASE_URL, "https://gw.example.com/"),
        ])
        .unwrap();
        assert_eq!(cfg.base_url, "https://gw.example.com");
        assert_eq!(cfg.listen, ":8080");
        assert_eq!(cfg.data_dir, "/data");
        assert_eq!(cfg.web_dir, "web/out");
        assert!(cfg.proxies.is_none());
    }

    #[test]
    fn load_rejects() {
        let key = good_key();
        let short = STANDARD.encode([0u8; 16]);
        let base = (ENV_BASE_URL, "https://gw.example.com");
        let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
            ("missing key", vec![base]),
            ("short key", vec![(ENV_MASTER_KEY, &short), base]),
            ("bad base64", vec![(ENV_MASTER_KEY, "not base64!"), base]),
            ("missing base", vec![(ENV_MASTER_KEY, &key)]),
            (
                "http public host",
                vec![
                    (ENV_MASTER_KEY, &key),
                    (ENV_BASE_URL, "http://gw.example.com"),
                ],
            ),
            (
                "relative base",
                vec![(ENV_MASTER_KEY, &key), (ENV_BASE_URL, "gw.example.com")],
            ),
            (
                "base with query",
                vec![
                    (ENV_MASTER_KEY, &key),
                    (ENV_BASE_URL, "https://gw.example.com/?x=1"),
                ],
            ),
            (
                "proxies no cidr",
                vec![
                    (ENV_MASTER_KEY, &key),
                    base,
                    (ENV_TRUSTED_PROXIES, "X-Real-IP@"),
                ],
            ),
            (
                "proxies bad cidr",
                vec![
                    (ENV_MASTER_KEY, &key),
                    base,
                    (ENV_TRUSTED_PROXIES, "X-Real-IP@300.0.0.0/8"),
                ],
            ),
        ];
        for (name, env) in cases {
            assert!(load(&env).is_err(), "{name}: accepted");
        }
    }

    #[test]
    fn load_reports_all_problems() {
        let err = load(&[]).unwrap_err().to_string();
        assert!(
            err.contains(ENV_MASTER_KEY) && err.contains(ENV_BASE_URL),
            "err = {err}"
        );
    }

    #[test]
    fn localhost_http_allowed() {
        let key = good_key();
        for base in [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(
                load(&[(ENV_MASTER_KEY, &key), (ENV_BASE_URL, base)]).is_ok(),
                "{base}"
            );
        }
    }

    #[test]
    fn base_url_scheme_normalised() {
        let key = good_key();
        let cfg = load(&[
            (ENV_MASTER_KEY, &key),
            (ENV_BASE_URL, "HTTPS://GW.Example.com/"),
        ])
        .unwrap();
        // Go's url.String() lower-cases the scheme and keeps the host as written.
        assert_eq!(cfg.base_url, "https://GW.Example.com");
        assert!(cfg.secure_cookies());
    }

    #[test]
    fn raw_url_key_accepted() {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xfbu8; 32]);
        assert_eq!(parse_master_key("K", &raw).unwrap(), [0xfb; 32]);
    }

    #[test]
    fn client_ip() {
        let key = good_key();
        let mut headers = HeaderMap::new();
        headers.insert("X-Real-IP", "203.0.113.9".parse().unwrap());
        let remote: SocketAddr = "172.18.0.2:5555".parse().unwrap();

        let direct = load(&[
            (ENV_MASTER_KEY, &key),
            (ENV_BASE_URL, "https://gw.example.com"),
        ])
        .unwrap();
        assert_eq!(direct.client_ip(&headers, remote), "172.18.0.2");
        let proxied = load(&[
            (ENV_MASTER_KEY, &key),
            (ENV_BASE_URL, "https://gw.example.com"),
            (ENV_TRUSTED_PROXIES, "X-Real-IP@172.16.0.0/12"),
        ])
        .unwrap();
        assert_eq!(proxied.client_ip(&headers, remote), "203.0.113.9");
    }

    #[test]
    fn public_env_hides_key() {
        let key = good_key();
        let cfg = load(&[
            (ENV_MASTER_KEY, &key),
            (ENV_BASE_URL, "https://gw.example.com"),
        ])
        .unwrap();
        let env = cfg.public_env();
        assert_eq!(env[0].value, "set");
        assert!(env[0].secret);
        assert!(!format!("{cfg:?}").contains("master_key"));
    }
}

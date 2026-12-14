use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::provider::{Error, Provider, RetrieveError, status_line};

/// Token endpoint answers are read up to this size.
const MAX_TOKEN_BODY: usize = 1 << 20;
/// Revocation answers are read up to this size, for the error message.
const MAX_REVOKE_BODY: usize = 4096;

/// What the gateway stores (sealed) for an OAuth upstream. The JSON shape is
/// shared with the Go gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    #[serde(rename = "accessToken", default)]
    pub access_token: String,
    #[serde(rename = "refreshToken", default)]
    pub refresh_token: String,
    #[serde(with = "go_time", default = "go_zero_time")]
    pub expiry: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// Who the grant belongs to, from the id_token of the code exchange (kept
    /// across refreshes), for diagnostics: a mailbox signing in with another
    /// account's token shows up in the logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<TokenAccount>,
    /// The OpenID Connect id_token of a code exchange, read once for the
    /// address and never stored.
    #[serde(skip)]
    pub id_token: String,
}

impl Default for Token {
    fn default() -> Self {
        Token {
            access_token: String::new(),
            refresh_token: String::new(),
            expiry: go_zero_time(),
            scope: String::new(),
            account: None,
            id_token: String::new(),
        }
    }
}

/// Go's zero `time.Time`, 0001-01-01T00:00:00Z.
pub(crate) fn go_zero_time() -> DateTime<Utc> {
    DateTime::from_timestamp(-62_135_596_800, 0).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// Go's JSON encoding of `time.Time`: RFC 3339 with nanoseconds, trailing
/// zeros trimmed.
mod go_time {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        let mut out = t.format("%Y-%m-%dT%H:%M:%S").to_string();
        let nanos = t.timestamp_subsec_nanos();
        if nanos != 0 {
            let frac = format!("{nanos:09}");
            out.push('.');
            out.push_str(frac.trim_end_matches('0'));
        }
        out.push('Z');
        s.serialize_str(&out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        let s = String::deserialize(d)?;
        DateTime::parse_from_rfc3339(&s)
            .map(|t| t.with_timezone(&Utc))
            .map_err(serde::de::Error::custom)
    }
}

/// Identifies the account of a grant (no secrets).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAccount {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(
        rename = "preferredUsername",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub preferred_username: String,
}

impl TokenAccount {
    /// Lists the account for logs ("-" for an unknown one).
    pub fn describe(a: Option<&TokenAccount>) -> String {
        match a {
            None => "-".to_string(),
            Some(a) => a.to_string(),
        }
    }
}

impl std::fmt::Display for TokenAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "oid={} tid={} email={} preferred_username={}",
            self.oid, self.tid, self.email, self.preferred_username
        )
    }
}

#[derive(Deserialize)]
struct IdTokenAccount {
    #[serde(default)]
    oid: Option<String>,
    #[serde(default)]
    tid: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
}

impl Token {
    /// Reads the identifying claims of the token's id_token; None without one.
    /// The token came straight from the token endpoint, so its signature is
    /// not checked.
    pub fn account_from_id_token(&self) -> Option<TokenAccount> {
        let parts: Vec<&str> = self.id_token.split('.').collect();
        let [_, payload, _] = parts.as_slice() else {
            return None;
        };
        let raw = URL_SAFE_NO_PAD.decode(payload).ok()?;
        let c: IdTokenAccount = serde_json::from_slice(&raw).ok()?;
        Some(TokenAccount {
            oid: c.oid.unwrap_or_default(),
            tid: c.tid.unwrap_or_default(),
            sub: c.sub.unwrap_or_default(),
            email: c.email.unwrap_or_default(),
            preferred_username: c.preferred_username.unwrap_or_default(),
        })
    }
}

/// A provider with the app credentials the admin entered.
#[derive(Clone, Debug)]
pub struct Client {
    pub provider: Provider,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
}

/// Returns a PKCE code verifier: 32 random octets, base64url.
pub fn new_verifier() -> String {
    let mut data = [0u8; 32];
    // The OS random source failing leaves no way to make a secret; Go panics too.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut data).expect("random source");
    URL_SAFE_NO_PAD.encode(data)
}

/// The S256 PKCE challenge of a verifier.
pub fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl Client {
    /// The authorization URL for state, the PKCE verifier and an optional
    /// login hint.
    pub fn auth_code_url(&self, state: &str, verifier: &str, login_hint: &str) -> String {
        let mut v = Values::default();
        v.set("response_type", "code");
        v.set("client_id", &self.client_id);
        if !self.redirect_url.is_empty() {
            v.set("redirect_uri", &self.redirect_url);
        }
        if !self.provider.scopes.is_empty() {
            v.set("scope", &self.provider.scopes.join(" "));
        }
        if !state.is_empty() {
            v.set("state", state);
        }
        v.set("code_challenge_method", "S256");
        v.set("code_challenge", &s256_challenge(verifier));
        for (k, val) in &self.provider.auth_params {
            v.set(k, val);
        }
        if !login_hint.is_empty() {
            v.set("login_hint", login_hint);
        }
        let sep = if self.provider.auth_url.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{}{sep}{}", self.provider.auth_url, v.encode())
    }

    /// Trades an authorization code for tokens. `hc` carries the proxy and
    /// the timeout.
    pub async fn exchange(
        &self,
        hc: &reqwest::Client,
        code: &str,
        verifier: &str,
    ) -> Result<Token, Error> {
        let mut v = Values::default();
        v.set("grant_type", "authorization_code");
        v.set("code", code);
        if !self.redirect_url.is_empty() {
            v.set("redirect_uri", &self.redirect_url);
        }
        v.set("code_verifier", verifier);
        let t = self.retrieve(hc, v).await.map_err(|e| self.classify(e))?;
        if t.refresh_token.is_empty() {
            return Err(Error::NoRefreshToken);
        }
        Ok(from_answer(t, ""))
    }

    /// Gets a new access token. The provider may rotate the refresh token
    /// (Microsoft does); the returned token keeps the old one when it does not.
    pub async fn refresh(&self, hc: &reqwest::Client, refresh_token: &str) -> Result<Token, Error> {
        if refresh_token.is_empty() {
            return Err(Error::RefreshTokenNotSet);
        }
        let mut v = Values::default();
        v.set("grant_type", "refresh_token");
        v.set("refresh_token", refresh_token);
        let t = self.retrieve(hc, v).await.map_err(|e| self.classify(e))?;
        Ok(from_answer(t, refresh_token))
    }

    /// Ends the grant behind tok, best effort.
    pub async fn revoke(&self, hc: &reqwest::Client, tok: &Token) -> Result<(), Error> {
        if let Some(revoke) = self.provider.revoke {
            return revoke(hc, &self.provider, tok).await;
        }
        if self.provider.revoke_url.is_empty() {
            return Ok(());
        }
        let t = if tok.refresh_token.is_empty() {
            &tok.access_token
        } else {
            &tok.refresh_token
        };
        let mut v = Values::default();
        v.set("token", t);
        let mut res = hc
            .post(&self.provider.revoke_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(v.encode())
            .send()
            .await?;
        let status = res.status();
        let body = read_limited(&mut res, MAX_REVOKE_BODY)
            .await
            .unwrap_or_default();
        // 400 invalid_token: already revoked or expired, which is the goal.
        if !status.is_success() && status != reqwest::StatusCode::BAD_REQUEST {
            return Err(Error::Revoke {
                status: status_line(status.as_u16()),
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(())
    }

    /// Posts a token request with the client credentials in the form (both
    /// Google and Microsoft take them there).
    async fn retrieve(&self, hc: &reqwest::Client, mut v: Values) -> Result<Answer, Error> {
        if !self.client_id.is_empty() {
            v.set("client_id", &self.client_id);
        }
        if !self.client_secret.is_empty() {
            v.set("client_secret", &self.client_secret);
        }
        let mut res = hc
            .post(&self.provider.token_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(v.encode())
            .send()
            .await?;
        let status = res.status().as_u16();
        let content_type = res
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = read_limited(&mut res, MAX_TOKEN_BODY).await?;
        parse_answer(status, &content_type, body)
    }

    /// Maps the provider's error codes to InvalidGrant / InvalidClient;
    /// anything else (network, 5xx, temporarily_unavailable) is returned as is
    /// and is retried by the caller.
    fn classify(&self, err: Error) -> Error {
        let Error::Retrieve(re) = err else {
            return err;
        };
        if let Some(classify) = self.provider.classify_error {
            return classify(re.status, &re.body);
        }
        match re.error_code.as_str() {
            // interaction_required / consent_required / login_required: OpenID
            // Connect's "the user must come back" (MFA, Conditional Access, consent).
            "invalid_grant" | "interaction_required" | "consent_required" | "login_required" => {
                Error::InvalidGrant(re.error_description)
            }
            "invalid_client" | "unauthorized_client" => Error::InvalidClient(re.error_description),
            _ => Error::Retrieve(re),
        }
    }
}

/// A successful token endpoint answer.
#[derive(Debug, Default)]
struct Answer {
    access_token: String,
    refresh_token: String,
    /// None: the answer had no (or a zero) lifetime.
    expiry: Option<DateTime<Utc>>,
    scope: String,
    id_token: String,
}

fn from_answer(t: Answer, refresh: &str) -> Token {
    let refresh_token = if t.refresh_token.is_empty() {
        refresh.to_string()
    } else {
        t.refresh_token
    };
    Token {
        access_token: t.access_token,
        refresh_token,
        expiry: t.expiry.unwrap_or_else(|| Utc::now() + TimeDelta::hours(1)),
        scope: t.scope,
        account: None,
        id_token: t.id_token,
    }
}

#[derive(Deserialize)]
struct TokenJson {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default)]
    error_uri: Option<String>,
}

/// expires_in as a number or a numeric string (at least PayPal sends one),
/// capped like Go's int32.
fn expires_in(v: &Option<serde_json::Value>) -> Result<i64, String> {
    let n = match v {
        None | Some(serde_json::Value::Null) => return Ok(0),
        Some(serde_json::Value::Number(n)) => n.as_i64(),
        Some(serde_json::Value::String(s)) => s.parse::<i64>().ok(),
        Some(other) => return Err(format!("expires_in: unexpected {other}")),
    };
    n.map(|n| n.min(i64::from(i32::MAX)))
        .ok_or_else(|| "expires_in: not an integer".to_string())
}

/// Reads a token endpoint answer the way golang.org/x/oauth2 does: a form or
/// text/plain body as a query string, anything else as JSON; an error status
/// or an `error` field is a [`RetrieveError`].
fn parse_answer(status: u16, content_type: &str, body: Vec<u8>) -> Result<Answer, Error> {
    let failure = !(200..=299).contains(&status);
    let mut re = RetrieveError {
        status,
        body,
        ..Default::default()
    };
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let answer = if media == "application/x-www-form-urlencoded" || media == "text/plain" {
        let vals: Vec<(String, String)> = url::form_urlencoded::parse(&re.body)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let get = |k: &str| {
            vals.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        re.error_code = get("error");
        re.error_description = get("error_description");
        re.error_uri = get("error_uri");
        let expires = get("expires_in").parse::<i64>().unwrap_or(0);
        Answer {
            access_token: get("access_token"),
            refresh_token: get("refresh_token"),
            expiry: lifetime(expires),
            scope: form_extra_string(&get("scope")),
            id_token: form_extra_string(&get("id_token")),
        }
    } else {
        let parsed = serde_json::from_slice::<TokenJson>(&re.body)
            .map_err(|e| e.to_string())
            .and_then(|tj| expires_in(&tj.expires_in).map(|n| (tj, n)));
        let (tj, expires) = match parsed {
            Ok(v) => v,
            Err(_) if failure => return Err(Error::Retrieve(re)),
            Err(e) => return Err(Error::Decode(e)),
        };
        re.error_code = tj.error.unwrap_or_default();
        re.error_description = tj.error_description.unwrap_or_default();
        re.error_uri = tj.error_uri.unwrap_or_default();
        let raw: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&re.body).unwrap_or_default();
        let extra = |k: &str| {
            raw.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        Answer {
            access_token: tj.access_token.unwrap_or_default(),
            refresh_token: tj.refresh_token.unwrap_or_default(),
            expiry: lifetime(expires),
            scope: extra("scope"),
            id_token: extra("id_token"),
        }
    };
    // Some servers answer 200 with an error.
    if failure || !re.error_code.is_empty() {
        return Err(Error::Retrieve(re));
    }
    if answer.access_token.is_empty() {
        return Err(Error::MissingAccessToken);
    }
    Ok(answer)
}

fn lifetime(seconds: i64) -> Option<DateTime<Utc>> {
    (seconds != 0).then(|| Utc::now() + TimeDelta::seconds(seconds))
}

/// A form answer's extra value is a string unless it reads as a number (as
/// `oauth2.Token.Extra` does).
fn form_extra_string(v: &str) -> String {
    let s = v.trim();
    let numeric = match s.matches('.').count() {
        0 => s.parse::<i64>().is_ok(),
        1 => s.parse::<f64>().is_ok(),
        _ => false,
    };
    if numeric {
        String::new()
    } else {
        v.to_string()
    }
}

/// Reads a response body up to `limit` bytes; the rest is dropped.
pub(crate) async fn read_limited(
    res: &mut reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, reqwest::Error> {
    let mut out = Vec::new();
    while out.len() < limit {
        let Some(chunk) = res.chunk().await? else {
            break;
        };
        let take = chunk.len().min(limit - out.len());
        out.extend_from_slice(chunk.get(..take).unwrap_or_default());
    }
    Ok(out)
}

/// Form values encoded like Go's `url.Values.Encode`: sorted by key, one
/// value per key here.
#[derive(Default)]
pub(crate) struct Values(std::collections::BTreeMap<String, String>);

impl Values {
    pub(crate) fn set(&mut self, k: &str, v: &str) {
        self.0.insert(k.to_string(), v.to_string());
    }

    pub(crate) fn encode(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.0 {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(&query_escape(k));
            out.push('=');
            out.push_str(&query_escape(v));
        }
        out
    }
}

/// Go's `url.QueryEscape`.
pub(crate) fn query_escape(s: &str) -> String {
    escape(s, b"-_.~", true)
}

/// Go's `url.PathEscape`.
pub(crate) fn path_escape(s: &str) -> String {
    escape(s, b"-_.~$&+:=@", false)
}

fn escape(s: &str, keep: &[u8], space_plus: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || keep.contains(&b) {
            out.push(char::from(b));
        } else if b == b' ' && space_plus {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_json_shape() {
        let t = Token {
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expiry: DateTime::from_timestamp(1_795_000_000, 120_000_000).unwrap(),
            scope: String::new(),
            account: Some(TokenAccount {
                oid: "o".into(),
                preferred_username: "me@example.com".into(),
                ..Default::default()
            }),
            id_token: "never stored".into(),
        };
        let s = serde_json::to_string(&t).unwrap();
        assert_eq!(
            s,
            r#"{"accessToken":"at","refreshToken":"rt","expiry":"2026-11-18T11:06:40.12Z","account":{"oid":"o","preferredUsername":"me@example.com"}}"#
        );
        // As Go writes it, with an offset and a scope.
        let back: Token = serde_json::from_str(
            r#"{"accessToken":"at","refreshToken":"rt","expiry":"2026-11-18T12:06:40.12+01:00","scope":"s"}"#,
        )
        .unwrap();
        assert_eq!(back.expiry, t.expiry);
        assert_eq!(back.scope, "s");
        assert!(back.account.is_none() && back.id_token.is_empty());
        let zero: Token = serde_json::from_str("{}").unwrap();
        assert_eq!(
            serde_json::to_string(&zero).unwrap(),
            r#"{"accessToken":"","refreshToken":"","expiry":"0001-01-01T00:00:00Z"}"#
        );
    }

    #[cfg(feature = "test-support")]
    mod against_stand_in {
        use super::super::*;
        use crate::pkg::oauthtest;
        use crate::service::oauth::all;

        fn client(s: &oauthtest::Server, name: &str) -> Client {
            let mut p = all().remove(name).unwrap();
            p.auth_url = s.auth_url();
            p.token_url = s.token_url();
            p.revoke_url = s.revoke_url();
            s.set_client("cid", "secret");
            Client {
                provider: p,
                client_id: "cid".into(),
                client_secret: "secret".into(),
                redirect_url: "http://localhost/callback".into(),
            }
        }

        async fn authorize(c: &Client, verifier: &str) -> String {
            oauthtest::install_crypto_provider();
            let no_follow = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let res = no_follow
                .get(c.auth_code_url("st", verifier, "user@example.com"))
                .send()
                .await
                .unwrap();
            let loc = url::Url::parse(res.headers()["location"].to_str().unwrap()).unwrap();
            let q: std::collections::HashMap<String, String> =
                loc.query_pairs().into_owned().collect();
            assert_eq!(q["state"], "st");
            q["code"].clone()
        }

        #[tokio::test]
        async fn exchange_refresh_revoke() {
            let s = oauthtest::Server::start().await;
            s.set_authorize_user("user@example.com");
            let c = client(&s, "google");
            let url = c.auth_code_url("st", "v", "user@example.com");
            assert!(url.contains("access_type=offline") && url.contains("prompt=consent"));
            assert!(url.contains("scope=https%3A%2F%2Fmail.google.com%2F"));
            assert!(url.contains("code_challenge_method=S256&"));

            let hc = oauthtest::http_client();
            let verifier = new_verifier();
            assert_eq!(verifier.len(), 43);
            let code = authorize(&c, &verifier).await;
            // A wrong verifier is refused like a bad code.
            let err = c.exchange(&hc, &code, "wrong").await.unwrap_err();
            assert!(matches!(err, Error::InvalidGrant(_)), "{err}");

            let code = authorize(&c, &verifier).await;
            let tok = c.exchange(&hc, &code, &verifier).await.unwrap();
            assert_eq!(
                s.validate(&tok.access_token).as_deref(),
                Some("user@example.com")
            );
            assert!(tok.id_token.is_empty() && tok.expiry > Utc::now());
            let req = &s.requests()[1];
            assert_eq!(req.get("client_secret"), "secret");
            assert_eq!(req.get("redirect_uri"), "http://localhost/callback");

            // No rotation: the old refresh token stays.
            let r = c.refresh(&hc, &tok.refresh_token).await.unwrap();
            assert_eq!(r.refresh_token, tok.refresh_token);
            assert_ne!(r.access_token, tok.access_token);

            s.fail_next("temporarily_unavailable");
            let err = c.refresh(&hc, &tok.refresh_token).await.unwrap_err();
            assert!(matches!(err, Error::Retrieve(_)) && !err.is_auth(), "{err}");
            s.fail_next("invalid_client");
            let err = c.refresh(&hc, &tok.refresh_token).await.unwrap_err();
            assert!(matches!(err, Error::InvalidClient(_)), "{err}");

            c.revoke(&hc, &tok).await.unwrap();
            assert_eq!(s.revoked(), vec![tok.refresh_token.clone()]);
            // Already revoked: 400 invalid_token, which is the goal.
            c.revoke(&hc, &tok).await.unwrap();
            let err = c.refresh(&hc, &tok.refresh_token).await.unwrap_err();
            assert!(matches!(err, Error::InvalidGrant(_)), "{err}");
        }

        #[tokio::test]
        async fn microsoft_exchange_and_errors() {
            let s = oauthtest::Server::start().await;
            s.set_authorize_user("me@outlook.com");
            s.set_tenant_id(crate::service::upstream::microsoft::PERSONAL_TENANT);
            let c = client(&s, "microsoft");
            let hc = oauthtest::http_client();
            let verifier = new_verifier();
            let code = authorize(&c, &verifier).await;
            let tok = c.exchange(&hc, &code, &verifier).await.unwrap();
            assert_eq!(
                (c.provider.email)(&hc, &c.provider, &tok).await.unwrap(),
                "me@outlook.com"
            );
            let a = tok.account_from_id_token().unwrap();
            assert_eq!(a.email, "me@outlook.com");
            assert_eq!(
                (c.provider.mailbox.unwrap())(&tok, "me@outlook.com"),
                ("me@outlook.com".to_string(), true)
            );

            s.fail_next_with(oauthtest::Failure {
                code: "invalid_request".into(),
                aadsts: 700082,
                ..Default::default()
            });
            let err = c.refresh(&hc, &tok.refresh_token).await.unwrap_err();
            assert!(
                matches!(&err, Error::InvalidGrant(d) if d.contains("AADSTS700082") && !d.contains("Trace ID")),
                "{err}"
            );
            s.fail_next_with(oauthtest::Failure {
                status: 429,
                code: "temporarily_unavailable".into(),
                aadsts: 0,
            });
            let err = c.refresh(&hc, &tok.refresh_token).await.unwrap_err();
            assert!(matches!(err, Error::Microsoft(_)), "{err}");
            // Microsoft has no revocation endpoint.
            let mut no_revoke = c.clone();
            no_revoke.provider.revoke_url = String::new();
            no_revoke.revoke(&hc, &tok).await.unwrap();
            assert!(s.revoked().is_empty());
        }

        #[tokio::test]
        async fn no_refresh_token_and_missing_access_token() {
            assert!(matches!(
                parse_answer(
                    200,
                    "application/json",
                    br#"{"token_type":"Bearer"}"#.to_vec()
                ),
                Err(Error::MissingAccessToken)
            ));
            // Some servers answer 200 with an error.
            assert!(matches!(
                parse_answer(
                    200,
                    "application/json",
                    br#"{"error":"invalid_grant"}"#.to_vec()
                ),
                Err(Error::Retrieve(_))
            ));
            let a = parse_answer(
                200,
                "application/x-www-form-urlencoded; charset=utf-8",
                b"access_token=x&expires_in=60&scope=a+b".to_vec(),
            )
            .unwrap();
            assert_eq!((a.access_token.as_str(), a.scope.as_str()), ("x", "a b"));
            let a = parse_answer(
                200,
                "application/json",
                br#"{"access_token":"x","expires_in":"3600"}"#.to_vec(),
            )
            .unwrap();
            assert!(a.expiry.is_some());
        }
    }

    #[test]
    fn go_escaping() {
        assert_eq!(query_escape("a b/c~*"), "a+b%2Fc~%2A");
        assert_eq!(path_escape("a b/c@d"), "a%20b%2Fc@d");
    }
}

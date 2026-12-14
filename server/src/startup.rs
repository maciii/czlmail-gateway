//! Non-secret preflight for the offline compatibility harness. No host
//! environment, listener, path access, credential validation or proxy trust.
use http::Uri;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};
const BASE: &str = "GATEWAY_BASE_URL";
const LISTEN: &str = "GATEWAY_LISTEN";
const DATA: &str = "GATEWAY_DATA_DIR";
const WEB: &str = "GATEWAY_WEB_DIR";
const TRUST: &str = "GATEWAY_TRUSTED_PROXIES";

/// Only named public fixture settings. Key presence is a synthetic label,
/// never a decision to authorize startup or a substitute for a real key.
pub fn project(env: &BTreeMap<String, String>, key_present: bool) -> Value {
    if env
        .keys()
        .any(|k| !matches!(k.as_str(), BASE | LISTEN | DATA | WEB | TRUST))
    {
        return json!({"error":"unexpected setting"});
    }
    let read = |k: &str| env.get(k).map(|s| s.trim()).unwrap_or("");
    let mut errors = Vec::new();
    if !key_present {
        errors.push(
            "GATEWAY_MASTER_KEY is required: 32 random bytes in base64 (openssl rand -base64 32)"
                .to_string(),
        );
    }
    let base = match origin(read(BASE)) {
        Ok(s) => s,
        Err(msg) => {
            errors.push(format!("{BASE} {msg}"));
            String::new()
        }
    };
    let proxy = read(TRUST);
    if let Err(msg) = validate_proxy_list(proxy) {
        errors.push(msg);
    }
    if !errors.is_empty() {
        return json!({"error":errors.join("\n")});
    }
    let listen = defaulted(read(LISTEN), ":8080");
    let root = defaulted(read(DATA), "/data");
    let web = defaulted(read(WEB), "web/out");
    json!({
        "public":[
            {"name":"GATEWAY_MASTER_KEY","value":"set","secret":true},
            {"name":BASE,"value":base,"secret":false},
            {"name":LISTEN,"value":listen,"secret":false},
            {"name":DATA,"value":root,"secret":false},
            {"name":WEB,"value":web,"secret":false},
            {"name":TRUST,"value":proxy,"secret":false}
        ],
        "secure":base.starts_with("https://"),
        "proxyConfigured":!proxy.is_empty(),
        "main":join(root,"gateway.sqlite"),
        "index":join(root,"upstreams/test_A-1.sqlite"),
        "cache":join(root,"cache/mail"),
        "admin":format!("{base}/admin/")
    })
}

fn defaulted<'a>(s: &'a str, default: &'a str) -> &'a str {
    if s.is_empty() { default } else { s }
}

// Lexical Linux filepath.Join for reporting only; do not resolve symlinks.
fn join(root: &str, leaf: &str) -> String {
    let absolute = root.starts_with('/');
    let mut parts = Vec::new();
    for part in root.split('/') {
        match part {
            "" | "." => (),
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if absolute => (),
            _ => parts.push(part),
        }
    }
    parts.push(leaf);
    format!("{}{}", if absolute { "/" } else { "" }, parts.join("/"))
}

// Restricted to ordinary ASCII origins and already escaped paths. Reject
// inline credentials rather than projecting them into an admin response.
pub(crate) fn origin(raw: &str) -> Result<String, &'static str> {
    const INVALID: &str = "is not an absolute URL";
    if raw.is_empty() {
        return Err("is required, e.g. https://mail-gw.example.com");
    }
    let (without_fragment, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let (scheme, rest) = without_fragment.split_once("://").ok_or(INVALID)?;
    let uri: Uri = without_fragment.parse().map_err(|_| INVALID)?;
    let authority = uri.authority().ok_or(INVALID)?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(INVALID);
    }
    if let Some(port) = authority
        .as_str()
        .strip_prefix(authority.host())
        .and_then(|s| s.strip_prefix(':'))
        && !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(INVALID);
    }
    let path = uri.path().as_bytes();
    for (i, b) in path.iter().enumerate() {
        if *b == b'%'
            && !path
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(INVALID);
        }
    }
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https"
        && !(scheme == "http" && matches!(authority.host(), "localhost" | "127.0.0.1" | "[::1]"))
    {
        return Err("must use https (http is allowed only for localhost)");
    }
    if uri.query().is_some_and(|q| !q.is_empty()) || !fragment.is_empty() {
        return Err("must not have a query or fragment");
    }
    Ok(format!("{scheme}://{}", rest.trim_end_matches('/')))
}

// Validate the configured list only; do not read or act on any HTTP header.
fn validate_proxy_list(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    let Some((_, list)) = raw
        .split_once('@')
        .filter(|(h, l)| !h.trim().is_empty() && !l.trim().is_empty())
    else {
        return Err(format!(
            "{TRUST} must look like X-Real-IP@172.16.0.0/12,10.0.0.0/8"
        ));
    };
    let mut any = false;
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        any = true;
        if let Some((address, prefix)) = item.split_once('/') {
            let valid = address.parse::<IpAddr>().is_ok_and(|addr| {
                prefix.bytes().all(|b| b.is_ascii_digit())
                    && prefix
                        .parse::<u8>()
                        .is_ok_and(|n| n <= if addr.is_ipv4() { 32 } else { 128 })
            });
            if !valid {
                return Err(format!(
                    "{TRUST}: iputil: invalid CIDR {item:?}: invalid CIDR address: {item}"
                ));
            }
        } else if item.parse::<IpAddr>().is_err() {
            return Err(format!("{TRUST}: iputil: invalid IP {item:?}"));
        }
    }
    if !any {
        return Err(format!(
            "{TRUST}: iputil: at least one trusted CIDR is required"
        ));
    }
    Ok(())
}

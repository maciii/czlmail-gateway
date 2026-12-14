use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use serde::Serialize;

use crate::pkg::jmapserver::GatewayInfo;

/// Serves /.well-known/czlmail.json, the sign-in auto-configuration czlmail reads from
/// the server address. The gateway object tells the client it talks to a gateway and
/// where its admin is.
#[derive(Clone)]
pub struct CzlmailConfig {
    pub gateway: GatewayInfo,
}

#[derive(Serialize)]
struct CzlmailConfigView<'a> {
    version: i32,
    gateway: CzlmailGatewayView<'a>,
}

#[derive(Serialize)]
struct CzlmailGatewayView<'a> {
    name: &'a str,
    #[serde(rename = "adminUrl")]
    admin_url: &'a str,
    #[serde(rename = "protocolVersion")]
    protocol_version: i64,
    version: &'a str,
}

/// GET /.well-known/czlmail.json.
pub async fn czlmail_config(State(h): State<CzlmailConfig>) -> Response {
    let view = CzlmailConfigView {
        version: 1,
        gateway: CzlmailGatewayView {
            name: "czlmail 网关",
            admin_url: &h.gateway.admin_url,
            protocol_version: h.gateway.protocol_version,
            version: &h.gateway.version,
        },
    };
    // Serializing plain strings and numbers cannot fail.
    let mut body = serde_json::to_string(&view).unwrap_or_default();
    // Like Go's json.Encoder: HTML characters escaped, newline at the end.
    body = body
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    body.push('\n');
    (
        [
            (CONTENT_TYPE, "application/json; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    #[tokio::test]
    async fn czlmail_json() {
        let resp = czlmail_config(State(CzlmailConfig {
            gateway: GatewayInfo {
                version: "2026.12.0".into(),
                protocol_version: 1,
                admin_url: "https://gw.example.com/admin/?a=1&b=2".into(),
            },
        }))
        .await;
        assert_eq!(
            resp.headers()[CONTENT_TYPE],
            "application/json; charset=utf-8"
        );
        assert_eq!(resp.headers()[CACHE_CONTROL], "public, max-age=300");
        let body = to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "{\"version\":1,\"gateway\":{\"name\":\"czlmail 网关\",\"adminUrl\":\"https://gw.example.com/admin/?a=1\\u0026b=2\",\"protocolVersion\":1,\"version\":\"2026.12.0\"}}\n"
        );
    }
}

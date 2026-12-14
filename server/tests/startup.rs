#![cfg(feature = "offline-protocol")]

use czlmail_gateway::startup::project;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn startup_projection_matches_go() {
    let mut cases = Vec::new();
    let mut expected = Vec::new();
    let mut add = |base: &str, proxy: &str, key: bool, overrides: &[(&str, &str)]| {
        let mut env = BTreeMap::from([
            ("GATEWAY_BASE_URL".to_string(), base.to_string()),
            ("GATEWAY_TRUSTED_PROXIES".to_string(), proxy.to_string()),
        ]);
        for &(k, v) in overrides {
            env.insert(k.into(), v.into());
        }
        expected.push(project(&env, key));
        cases.push(json!({"env":env,"keyPresent":key}));
    };
    let base = "https://gateway.example.invalid";
    for origin in [
        base,
        "  https://gateway.example.invalid/path///  ",
        "HTTPS://GW.example.invalid:8443/v1/",
        "http://localhost:8080",
        "http://127.0.0.1",
        "http://[::1]:8080/",
        "https://gw.example.invalid/a%20b",
        "",
        "invalid",
        "https://",
        "http://public.example.invalid",
        "http://LOCALHOST",
        "https://gw.example.invalid/?a=b",
        "https://gw.example.invalid/#section",
        "https://gw.example.invalid:bad",
        "ftp://example.invalid",
        "https://gw.example.invalid/%ZZ",
    ] {
        add(origin, "", true, &[])
    }
    for proxy in [
        "  X-Real-IP@192.0.2.0/24  ",
        "X-Forwarded-For@ 192.0.2.7, , 2001:db8::/32,",
        "X-Real-IP@2001:db8::1",
        " ",
        "missing",
        " @192.0.2.0/24",
        "X-Real-IP@",
        "X-Real-IP@ , , ",
        "X-Real-IP@invalid",
        "X-Real-IP@300.0.0.0/8",
        "X-Real-IP@192.0.2.1/33",
        "X-Real-IP@2001:db8::/129",
    ] {
        add(base, proxy, true, &[])
    }
    add("", "", false, &[]);
    add(base, "", false, &[]);
    add("relative", "bad", false, &[]);
    for (listen, data, web) in [
        (":8080", "/data", "/usr/share/czlmail-gateway/web"),
        ("  ", "\t", "   "),
        (" 127.0.0.1:9090 ", " /srv//mail/./idx/../ ", " /srv/web/ "),
        ("[::1]:8000", "../storage/data", "static"),
        ("not-validated-by-load", "./data/../.", "web/out"),
        (":9191", "/../../", "/opt/web"),
    ] {
        add(
            base,
            "",
            true,
            &[
                ("GATEWAY_LISTEN", listen),
                ("GATEWAY_DATA_DIR", data),
                ("GATEWAY_WEB_DIR", web),
            ],
        );
    }
    assert_eq!(cases.len(), 38);
    // Do not pass ambient application settings to either go run or its child.
    let mut go = Command::new("go");
    go.env_clear();
    for var in ["PATH", "HOME", "TMPDIR", "GOPATH", "GOCACHE"] {
        if let Some(v) = std::env::var_os(var) {
            go.env(var, v);
        }
    }
    let mut child = go
        .args([
            "run",
            "-p=1",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata/startup",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOENV", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOMAXPROCS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&cases).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let oracle = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(expected.len(), oracle.len());
    for (i, (rust, go)) in expected.iter().zip(&oracle).enumerate() {
        assert_eq!(rust, go, "startup case {i}");
        if !rust["public"].is_null() {
            assert_eq!(
                rust["public"][0],
                json!({"name":"GATEWAY_MASTER_KEY","value":"set","secret":true})
            );
        }
    }
}

#[test]
fn checked_in_deployment_contract() {
    // Static drift guards only, not a Docker build or a Compose engine.
    let db = include_str!("../../database/database.go");
    assert!(db.contains("const MainFile = \"gateway.sqlite\""));
    assert!(db.contains("filepath.Join(dataDir, \"upstreams\", accountID+\".sqlite\")"));
    let app = include_str!("../../initapp/app.go");
    assert!(app.contains("filepath.Join(cfg.DataDir, \"cache\", \"mail\")"));
    assert!(app.contains("cfg.BaseURL + \"/admin/\""));
    let image = include_str!("../../Dockerfile");
    let compose = include_str!("../../docker-compose.yml");
    for fragment in [
        "-g 10001 gateway",
        "-u 10001 -G gateway",
        "USER gateway",
        "GATEWAY_LISTEN=:8080",
        "GATEWAY_DATA_DIR=/data",
        "GATEWAY_WEB_DIR=/usr/share/czlmail-gateway/web",
        "TZ=UTC",
        "VOLUME [\"/data\"]",
        "EXPOSE 8080",
        "http://127.0.0.1:8080/healthz",
        "ENTRYPOINT [\"/usr/local/bin/gateway\"]",
    ] {
        assert!(
            image.contains(fragment),
            "missing image contract: {fragment}"
        );
    }
    for fragment in [
        "${GATEWAY_PORT:-8080}:8080",
        "gateway-data:/data",
        "GATEWAY_MASTER_KEY: ${GATEWAY_MASTER_KEY:?",
        "GATEWAY_BASE_URL: ${GATEWAY_BASE_URL:?",
        "GATEWAY_LOG_LEVEL: ${GATEWAY_LOG_LEVEL:-info}",
        "TZ: ${TZ:-UTC}",
    ] {
        assert!(
            compose.contains(fragment),
            "missing compose contract: {fragment}"
        );
    }
}

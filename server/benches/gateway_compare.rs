//! Runs the same workload against two gateway binaries (the Go original and this
//! Rust port) and reports medians: startup, memory, first sync, JMAP latency and
//! throughput, push latency, the write path.
//!
//! Not part of the shipped binary: `cargo bench` builds it.
//!
//! ```sh
//! cargo build --release
//! (cd .. && go build -o gateway-go.exe .)
//! GATEWAY_TEST_IMAP_ADDR=127.0.0.1:1143 cargo bench --bench gateway_compare -- \
//!     --bin go=../gateway-go.exe --bin rust=target/release/gateway.exe --reps 3 --out bench.json
//! ```
//!
//! Each run gets a fresh data directory and fresh Dovecot users, pre-filled before
//! the gateway starts. Runs are sequential and alternate between the binaries.
//! `--merge old.json` adds earlier runs (e.g. of another binary) to the summary.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;

const USING: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];
const PASSWORD: &str = "test";
const FOLDERS: [(&str, usize); 5] = [
    ("INBOX", 2000),
    ("Archive", 1200),
    ("Sent", 800),
    ("Work", 600),
    ("Lists", 400),
];
const SMALL_UPSTREAMS: usize = 9;
const SMALL_MESSAGES: usize = 100;
const META_PROPS: [&str; 19] = [
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "sentAt",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "preview",
    "hasAttachment",
    "messageId",
    "inReplyTo",
    "bodyStructure",
];

// ---------------------------------------------------------------- process

struct Gateway {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Gateway {
    fn start(bin: &Path, data_dir: &Path, port: u16, key: &str) -> Self {
        Self::spawn(bin, data_dir, port, key, true)
    }

    /// `console`: a console of its own, so `stop` can send Ctrl-Break. Creating
    /// one costs Windows about 300 ms, so startup is timed without it.
    fn spawn(bin: &Path, data_dir: &Path, port: u16, key: &str, console: bool) -> Self {
        let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/out");
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .envs(std::env::vars().filter(|(k, _)| !k.starts_with("GATEWAY_")))
            .env("GATEWAY_MASTER_KEY", key)
            .env("GATEWAY_BASE_URL", format!("http://127.0.0.1:{port}"))
            .env("GATEWAY_LISTEN", format!("127.0.0.1:{port}"))
            .env("GATEWAY_DATA_DIR", data_dir)
            .env("GATEWAY_WEB_DIR", web)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(if console {
                CREATE_NEW_CONSOLE
            } else {
                CREATE_NO_WINDOW
            });
        }
        #[cfg(not(windows))]
        let _ = console;
        let mut child = cmd.spawn().expect("start gateway");
        let out = child.stdout.take().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l = Arc::clone(&lines);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                l.lock().unwrap().push(line);
            }
        });
        Self { child, lines }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    async fn wait_log(&self, prefix: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = self.lines.lock().unwrap().iter().find_map(|l| {
                let v: Value = serde_json::from_str(l).ok()?;
                v["msg"].as_str()?.starts_with(prefix).then_some(v)
            });
            if let Some(v) = found {
                return v;
            }
            assert!(Instant::now() < deadline, "no log line {prefix:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(&mut self) {
        interrupt(self.child.id());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                eprintln!("warning: gateway did not exit within 30 s; killed");
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn interrupt(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}

/// Ctrl-Break to the gateway's own console (see tests/binary_smoke.rs).
#[cfg(windows)]
fn interrupt(pid: u32) {
    let script = format!(
        r#"$s = '[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p);
[DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(IntPtr h, bool a);
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
Add-Type -MemberDefinition $s -Name K -Namespace W | Out-Null
[W.K]::FreeConsole() | Out-Null
if (-not [W.K]::AttachConsole({pid})) {{ exit 2 }}
[W.K]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) | Out-Null
if (-not [W.K]::GenerateConsoleCtrlEvent(1, 0)) {{ exit 3 }}
exit 0"#
    );
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status();
}

/// Memory and CPU of a process: working set (RSS), its peak, private
/// (anonymous) memory, CPU seconds. RSS also counts file pages the process
/// mapped (SQLite mmap); private memory does not.
#[derive(Clone, Copy, Debug, Default)]
struct Stats {
    rss_mb: f64,
    peak_mb: f64,
    private_mb: f64,
    cpu_s: f64,
}

#[cfg(windows)]
fn stats(pid: u32) -> Stats {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$p = Get-Process -Id {pid}; \"$($p.WorkingSet64) $($p.PeakWorkingSet64) $($p.TotalProcessorTime.TotalSeconds) $($p.PrivateMemorySize64)\""
            ),
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    let f: Vec<f64> = s
        .split_whitespace()
        .map(|x| x.replace(',', ".").parse().unwrap_or(0.0))
        .collect();
    Stats {
        rss_mb: f[0] / 1048576.0,
        peak_mb: f[1] / 1048576.0,
        private_mb: f[3] / 1048576.0,
        cpu_s: f[2],
    }
}

#[cfg(unix)]
fn stats(pid: u32) -> Stats {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let kb = |key: &str| -> f64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|r| r.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0.0)
    };
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: f64 = f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap();
    Stats {
        rss_mb: kb("VmRSS:") / 1024.0,
        peak_mb: kb("VmHWM:") / 1024.0,
        private_mb: kb("RssAnon:") / 1024.0,
        cpu_s: ticks / 100.0,
    }
}

// ---------------------------------------------------------------- IMAP fill

/// Deterministic xorshift, so every run gets the same mail.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const WORDS: [&str; 32] = [
    "the", "meeting", "invoice", "project", "update", "please", "review", "attached", "schedule",
    "budget", "release", "customer", "report", "quarter", "thanks", "regards", "deadline", "draft",
    "contract", "shipping", "order", "status", "team", "question", "follow", "notes", "summary",
    "proposal", "server", "deploy", "ticket", "weekly",
];

fn words(rng: &mut Rng, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + 16);
    let mut col = 0;
    while s.len() < bytes {
        let w = WORDS[rng.below(WORDS.len() as u64) as usize];
        s.push_str(w);
        col += w.len() + 1;
        if col > 70 {
            s.push_str("\r\n");
            col = 0;
        } else {
            s.push(' ');
        }
    }
    s
}

fn b64_lines(data: &[u8]) -> String {
    let enc = STANDARD.encode(data);
    let mut out = String::with_capacity(enc.len() + enc.len() / 76 * 2 + 2);
    for chunk in enc.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push_str("\r\n");
    }
    out
}

/// One realistic message of 2–50 KB: plain, alternative, or mixed with an attachment.
fn message(rng: &mut Rng, to: &str, n: usize, folder: &str) -> Vec<u8> {
    let sender = rng.below(50);
    let thread = rng.below(400);
    let reply = rng.below(5) == 0;
    // Newest first in time order: n=0 is the oldest.
    let ts = 1_750_000_000 + n as i64 * 3600;
    let date = chrono::DateTime::from_timestamp(ts, 0)
        .unwrap()
        .to_rfc2822();
    let subject = format!(
        "{}{} {} #{thread}",
        if reply { "Re: " } else { "" },
        WORDS[(thread % 32) as usize],
        WORDS[((thread / 32) % 32) as usize]
    );
    let mut h = format!(
        "From: Sender {sender} <sender{sender}@example.com>\r\nTo: <{to}>\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <{folder}.{n}.{}@bench.example.com>\r\nMIME-Version: 1.0\r\n",
        rng.next()
    );
    if reply {
        h.push_str(&format!(
            "In-Reply-To: <thread{thread}@bench.example.com>\r\nReferences: <thread{thread}@bench.example.com>\r\n"
        ));
    }
    let kind = rng.below(4);
    let body = match kind {
        0 => {
            let size = 2000 + rng.below(8000) as usize;
            format!(
                "Content-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
                words(rng, size)
            )
        }
        1 | 2 => {
            let size = 1000 + rng.below(9000) as usize;
            let text = words(rng, size);
            let html = format!(
                "<html><body><p>{}</p></body></html>",
                text.replace("\r\n", "<br>\r\n")
            );
            format!(
                "Content-Type: multipart/alternative; boundary=\"alt{n}\"\r\n\r\n--alt{n}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n--alt{n}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n--alt{n}--\r\n"
            )
        }
        _ => {
            let size = 500 + rng.below(3000) as usize;
            let text = words(rng, size);
            let att_len = 6000 + rng.below(28000) as usize;
            let att: Vec<u8> = (0..att_len).map(|_| rng.next() as u8).collect();
            let (name, ty) = if rng.below(2) == 0 {
                ("report.pdf", "application/pdf")
            } else {
                ("photo.png", "image/png")
            };
            format!(
                "Content-Type: multipart/mixed; boundary=\"mix{n}\"\r\n\r\n--mix{n}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n--mix{n}\r\nContent-Type: {ty}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}--mix{n}--\r\n",
                b64_lines(&att)
            )
        }
    };
    h.push_str(&body);
    h.into_bytes()
}

/// A plain IMAP connection for filling mailboxes (MULTIAPPEND + LITERAL+).
struct Imap {
    r: TokioBufReader<TcpStream>,
    tag: u32,
}

impl Imap {
    async fn login(addr: &str, user: &str) -> Self {
        let s = TcpStream::connect(addr).await.unwrap();
        s.set_nodelay(true).unwrap();
        let mut c = Self {
            r: TokioBufReader::new(s),
            tag: 0,
        };
        let mut greeting = String::new();
        c.r.read_line(&mut greeting).await.unwrap();
        let st = c.cmd(&format!("LOGIN {user} {PASSWORD}")).await;
        assert!(st.starts_with("OK"), "login: {st}");
        c
    }

    async fn cmd_raw(&mut self, data: &[u8]) -> String {
        self.tag += 1;
        let tag = format!("b{}", self.tag);
        let mut buf = format!("{tag} ").into_bytes();
        buf.extend_from_slice(data);
        buf.extend_from_slice(b"\r\n");
        self.r.get_mut().write_all(&buf).await.unwrap();
        let prefix = format!("{tag} ");
        loop {
            let mut line = String::new();
            let n = self.r.read_line(&mut line).await.unwrap();
            assert!(n > 0, "imap: connection closed");
            if let Some(st) = line.strip_prefix(&prefix) {
                return st.trim_end().to_owned();
            }
        }
    }

    async fn cmd(&mut self, c: &str) -> String {
        self.cmd_raw(c.as_bytes()).await
    }

    /// Appends `msgs` (raw, flags) in one MULTIAPPEND.
    async fn append_many(&mut self, folder: &str, msgs: &[(Vec<u8>, &str)]) {
        let mut buf = format!("APPEND \"{folder}\"").into_bytes();
        for (raw, flags) in msgs {
            buf.extend_from_slice(format!(" ({flags}) {{{}+}}\r\n", raw.len()).as_bytes());
            buf.extend_from_slice(raw);
        }
        let st = self.cmd_raw(&buf).await;
        assert!(st.starts_with("OK"), "append: {st}");
    }
}

fn flags_for(rng: &mut Rng) -> &'static str {
    match rng.below(20) {
        0 => "\\Seen \\Flagged",
        1..=13 => "\\Seen",
        _ => "",
    }
}

/// Creates a user with `plan` folders filled; returns the user name.
async fn fill_user(addr: &str, prefix: &str, plan: &[(&str, usize)]) -> String {
    let mut id = [0u8; 6];
    getrandom::fill(&mut id).unwrap();
    let user = format!("{prefix}{}", hex::encode(id));
    let email = format!("{user}@bench.example.com");
    let mut c = Imap::login(addr, &user).await;
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for (folder, count) in plan {
        if *folder != "INBOX" {
            let _ = c.cmd(&format!("CREATE \"{folder}\"")).await;
        }
        let mut n = 0;
        while n < *count {
            let batch: Vec<(Vec<u8>, &str)> = (n..(*count).min(n + 100))
                .map(|i| (message(&mut rng, &email, i, folder), flags_for(&mut rng)))
                .collect();
            n += batch.len();
            c.append_many(folder, &batch).await;
        }
    }
    let _ = c.cmd("LOGOUT").await;
    user
}

// ---------------------------------------------------------------- HTTP

struct Client {
    base: String,
    http: reqwest::Client,
    jar: BTreeMap<String, String>,
    basic: String,
}

impl Client {
    fn new(port: u16) -> Self {
        Self {
            base: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(120))
                .pool_max_idle_per_host(64)
                .build()
                .unwrap(),
            jar: BTreeMap::new(),
            basic: String::new(),
        }
    }

    async fn admin(&mut self, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut req = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(b.to_string());
        }
        if let Some(c) = self.jar.get("csrf_token") {
            req = req.header("X-CSRF-Token", c);
        }
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header("Cookie", c.join("; "));
        }
        let res = req.send().await.unwrap();
        for sc in res.headers().get_all("set-cookie") {
            let sc = sc.to_str().unwrap();
            let pair = sc.split(';').next().unwrap();
            let (k, v) = pair.split_once('=').unwrap();
            self.jar.insert(k.to_owned(), v.to_owned());
        }
        let status = res.status();
        let v: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
        assert!(
            status == 200 && v["code"] == 200,
            "{method} {path}: {status} {v}"
        );
        v["data"].clone()
    }

    fn jmap_req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base))
            .header("Authorization", &self.basic)
    }

    /// POSTs a JMAP request body; returns the method responses.
    async fn jmap_raw(&self, body: String) -> Value {
        let res = self
            .jmap_req(reqwest::Method::POST, "/jmap/api")
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = res.status();
        let raw = res.text().await.unwrap();
        assert_eq!(status, 200, "{raw}");
        let v: Value = serde_json::from_str(&raw).unwrap();
        v["methodResponses"].clone()
    }

    async fn call(&self, method: &str, args: Value) -> Value {
        let body = json!({"using": USING, "methodCalls": [[method, args, "c"]]}).to_string();
        let r = self.jmap_raw(body).await;
        assert_eq!(r[0][0], method, "{r}");
        r[0][1].clone()
    }

    async fn wait_upstreams_ok(&mut self, ids: &[String], timeout: Duration) -> Duration {
        let t0 = Instant::now();
        loop {
            let mut all = true;
            for id in ids {
                let u = self
                    .admin("GET", &format!("/api/admin/upstreams/{id}"), None)
                    .await;
                let st = u["status"]["state"].as_str().unwrap_or("").to_owned();
                if st != "ok" {
                    assert!(st != "error" && st != "authRequired", "upstream {id}: {u}");
                    all = false;
                    break;
                }
            }
            if all {
                return t0.elapsed();
            }
            assert!(
                t0.elapsed() < timeout,
                "upstreams not ok within {timeout:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn half_of(ids: &[String]) -> usize {
    ids.len() / 2
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_healthz(port: u16) -> Duration {
    let t0 = Instant::now();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    loop {
        // Windows retries a refused loopback connect for about a second; probe
        // with a short timeout first so the measurement is not quantised by that.
        let probe = tokio::time::timeout(
            Duration::from_millis(5),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await;
        if !matches!(probe, Ok(Ok(_))) {
            assert!(t0.elapsed() < Duration::from_secs(60), "no /healthz");
            tokio::time::sleep(Duration::from_millis(1)).await;
            continue;
        }
        if let Ok(r) = http
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await
            && r.status() == 200
        {
            return t0.elapsed();
        }
        assert!(t0.elapsed() < Duration::from_secs(60), "no /healthz");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

// ---------------------------------------------------------------- load

#[derive(Debug, Default, Clone, Copy)]
struct Load {
    p50: f64,
    p95: f64,
    p99: f64,
    rps: f64,
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i]
}

/// One gateway user with an upstream on the big mailbox.
struct User {
    c: Client,
    acct: String,
    inbox: String,
    ids: Vec<String>,
    since: String,
}

type Maker = Arc<dyn Fn(&User, usize) -> String + Send + Sync>;

/// `n` requests over `conc` workers; worker w uses `users[w % users.len()]` and
/// request i has body `make(user, i)`. Milliseconds.
async fn load(users: &[Arc<User>], conc: usize, n: usize, make: &Maker) -> Load {
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    for w in 0..conc {
        let u = Arc::clone(&users[w % users.len()]);
        let make = Arc::clone(make);
        let next = Arc::clone(&next);
        tasks.push(tokio::spawn(async move {
            let mut lat = Vec::new();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    return lat;
                }
                let body = make(&u, i);
                let t = Instant::now();
                let r = u.c.jmap_raw(body).await;
                lat.push(t.elapsed().as_secs_f64() * 1000.0);
                for m in r.as_array().unwrap() {
                    assert_ne!(m[0], "error", "{m}");
                }
            }
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    let wall = t0.elapsed().as_secs_f64();
    all.sort_by(f64::total_cmp);
    Load {
        p50: pct(&all, 0.5),
        p95: pct(&all, 0.95),
        p99: pct(&all, 0.99),
        rps: n as f64 / wall,
    }
}

fn record(m: &mut BTreeMap<String, f64>, name: &str, runs: &[(usize, Load)]) {
    let mut line = format!("  {name}:");
    for (conc, l) in runs {
        m.insert(format!("{name}_c{conc}_p50_ms"), l.p50);
        m.insert(format!("{name}_c{conc}_p95_ms"), l.p95);
        m.insert(format!("{name}_c{conc}_p99_ms"), l.p99);
        m.insert(format!("{name}_c{conc}_rps"), l.rps);
        line.push_str(&format!(
            " | c{conc} p50 {:.2} p95 {:.2} p99 {:.2} {:.0}/s",
            l.p50, l.p95, l.p99, l.rps
        ));
    }
    eprintln!("{line}");
}

fn basic(email: &str, pw: &Value) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{email}:{}", pw.as_str().unwrap()))
    )
}

/// Fills in a user's inbox id and its inbox ids, newest first.
async fn fill_ids(u: &mut User, expected: usize) {
    let mb = u.c.call("Mailbox/get", json!({"accountId": u.acct})).await;
    u.inbox = mb["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["role"] == "inbox")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let q = u
        .c
        .call(
            "Email/query",
            json!({"accountId": u.acct, "filter": {"inMailbox": u.inbox}, "sort": [{"property": "receivedAt", "isAscending": false}], "limit": expected}),
        )
        .await;
    u.ids = q["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(u.ids.len(), expected, "inbox ids");
}

// ---------------------------------------------------------------- one run

async fn run_once(bin: &Path, imap_addr: &str, quick: bool) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    let (ih, ip) = imap_addr.rsplit_once(':').unwrap();
    let ip: u16 = ip.parse().unwrap();

    eprintln!("  filling Dovecot");
    let t = Instant::now();
    let plan: Vec<(&str, usize)> = if quick {
        FOLDERS.iter().map(|(f, n)| (*f, n / 4)).collect()
    } else {
        FOLDERS.to_vec()
    };
    // The big mailbox, and one copy each for the three extra load users
    // (Dovecot limits connections per user, as real servers do).
    let fills: Vec<_> = (0..4)
        .map(|_| {
            let (addr, plan) = (imap_addr.to_owned(), plan.clone());
            tokio::spawn(async move { fill_user(&addr, "bench", &plan).await })
        })
        .collect();
    let mut bigs = Vec::new();
    for f in fills {
        bigs.push(f.await.unwrap());
    }
    let big = bigs[0].clone();
    let mut smalls = Vec::new();
    for _ in 0..SMALL_UPSTREAMS {
        smalls.push(fill_user(imap_addr, "small", &[("INBOX", SMALL_MESSAGES)]).await);
    }
    eprintln!("  filled in {:.1}s", t.elapsed().as_secs_f64());

    let dir = tempfile::tempdir().unwrap();
    let data_dir: PathBuf = dir.path().join("data");
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let key = STANDARD.encode(key);
    let port = free_port();

    // 1. Cold start.
    m.insert(
        "startup_cold_ms".into(),
        probe_startup(bin, None, &key).await,
    );
    let mut gw = Gateway::start(bin, &data_dir, port, &key);
    wait_healthz(port).await;
    let setup = gw.wait_log("no user yet").await;
    let token = url::Url::parse(setup["setup_url"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "token")
        .unwrap()
        .1
        .into_owned();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let st = stats(gw.pid());
    m.insert("rss_idle_mb".into(), st.rss_mb);
    m.insert("private_idle_mb".into(), st.private_mb);

    let mut c = Client::new(port);
    c.admin(
        "POST",
        "/api/admin/setup",
        Some(json!({"token": token, "email": "owner@example.com", "password": "correct horse battery"})),
    )
    .await;
    let pw = c
        .admin(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Bench"})),
        )
        .await;
    c.basic = basic("owner@example.com", &pw["password"]);
    c.admin(
        "PATCH",
        "/api/admin/settings",
        Some(json!({"security.allow_private_networks": true})),
    )
    .await;
    let add = |user: &str| {
        json!({
            "name": user, "email": format!("{user}@bench.example.com"),
            "imap": {"host": ih, "port": ip, "tls": "plain", "username": user, "password": PASSWORD},
            "smtp": {"host": "127.0.0.1", "port": 1025, "tls": "plain", "username": user, "password": "any"},
            "proxy": {"mode": "none"},
        })
    };

    // 3. First sync.
    let before = stats(gw.pid());
    let t = Instant::now();
    let up = c
        .admin("POST", "/api/admin/upstreams", Some(add(&big)))
        .await;
    let acct = up["id"].as_str().unwrap().to_owned();
    c.wait_upstreams_ok(std::slice::from_ref(&acct), Duration::from_secs(900))
        .await;
    m.insert("first_sync_s".into(), t.elapsed().as_secs_f64());
    let after = stats(gw.pid());
    m.insert("first_sync_cpu_s".into(), after.cpu_s - before.cpu_s);
    m.insert("rss_peak_first_sync_mb".into(), after.peak_mb);
    m.insert("rss_after_sync_mb".into(), after.rss_mb);
    m.insert("private_after_sync_mb".into(), after.private_mb);
    eprintln!(
        "  first sync {:.1}s cpu {:.1}s peak {:.0} MB",
        m["first_sync_s"], m["first_sync_cpu_s"], m["rss_peak_first_sync_mb"]
    );

    // 4a. The first Basic request verifies the app password (argon2id): a
    // Core/echo, so nothing else is in it.
    let t = Instant::now();
    c.jmap_raw(json!({"using": USING, "methodCalls": [["Core/echo", {}, "c"]]}).to_string())
        .await;
    m.insert(
        "jmap_cold_first_ms".into(),
        t.elapsed().as_secs_f64() * 1000.0,
    );
    let expected_inbox = plan[0].1;
    let mut owner = User {
        c,
        acct: acct.clone(),
        inbox: String::new(),
        ids: Vec::new(),
        since: String::new(),
    };
    fill_ids(&mut owner, expected_inbox).await;

    // The JMAP limit is 4 concurrent requests per user (RFC 8620
    // maxConcurrentRequests): concurrency 16 is four users with four each, every
    // one with its own upstream on its own copy of the big mailbox.
    let mut users = vec![owner];
    let mut extra_ids = Vec::new();
    for (k, mbox) in bigs.iter().enumerate().skip(1) {
        let email = format!("load{k}@example.com");
        let r = users[0]
            .c
            .admin(
                "POST",
                "/api/admin/users",
                Some(json!({"email": email, "password": "correct horse battery"})),
            )
            .await;
        extra_ids.push(r["id"].as_str().unwrap().to_owned());
        let mut c = Client::new(port);
        c.admin(
            "POST",
            "/api/admin/login",
            Some(json!({"email": email, "password": "correct horse battery"})),
        )
        .await;
        let pw = c
            .admin(
                "POST",
                "/api/admin/app-passwords",
                Some(json!({"name": "Bench"})),
            )
            .await;
        c.basic = basic(&email, &pw["password"]);
        let up = c
            .admin("POST", "/api/admin/upstreams", Some(add(mbox)))
            .await;
        let a = up["id"].as_str().unwrap().to_owned();
        c.wait_upstreams_ok(std::slice::from_ref(&a), Duration::from_secs(900))
            .await;
        let mut u = User {
            c,
            acct: a,
            inbox: String::new(),
            ids: Vec::new(),
            since: String::new(),
        };
        fill_ids(&mut u, expected_inbox).await;
        users.push(u);
    }

    // Email/changes since a state five keyword changes ago.
    for u in &mut users {
        let g =
            u.c.call(
                "Email/get",
                json!({"accountId": u.acct, "ids": [], "properties": ["id"]}),
            )
            .await;
        u.since = g["state"].as_str().unwrap().to_owned();
        let n = u.ids.len();
        for id in &u.ids[n - 5..] {
            u.c.call(
                "Email/set",
                json!({"accountId": u.acct, "update": {id: {"keywords/$flagged": true}}}),
            )
            .await;
        }
        let ch =
            u.c.call(
                "Email/changes",
                json!({"accountId": u.acct, "sinceState": u.since}),
            )
            .await;
        assert!(
            !ch["updated"].as_array().unwrap().is_empty(),
            "changes: {ch}"
        );
    }
    let users: Vec<Arc<User>> = users.into_iter().map(Arc::new).collect();
    let one = &users[..1];

    let (n1, n16) = if quick { (50, 320) } else { (200, 1600) };
    let req = |calls: Value| json!({"using": USING, "methodCalls": calls}).to_string();
    let body_props = json!([
        "id",
        "bodyStructure",
        "bodyValues",
        "textBody",
        "htmlBody",
        "attachments"
    ]);

    let scenarios: Vec<(&str, Maker)> = vec![
        (
            "mailbox_get",
            Arc::new(move |u: &User, _| req(json!([["Mailbox/get", {"accountId": u.acct}, "0"]]))),
        ),
        (
            "email_query",
            Arc::new(move |u: &User, _| {
                req(
                    json!([["Email/query", {"accountId": u.acct, "filter": {"inMailbox": u.inbox},
                    "sort": [{"property": "receivedAt", "isAscending": false}],
                    "limit": 50, "calculateTotal": true}, "0"]]),
                )
            }),
        ),
        (
            "email_get_50",
            Arc::new(move |u: &User, i| {
                let off = (i * 50) % (u.ids.len() / 2);
                req(
                    json!([["Email/get", {"accountId": u.acct, "ids": &u.ids[off..off + 50],
                    "properties": META_PROPS, "bodyProperties": ["type", "disposition", "name"]}, "0"]]),
                )
            }),
        ),
        (
            "batch_query_get",
            Arc::new(move |u: &User, _| {
                req(json!([
                    ["Email/query", {"accountId": u.acct, "filter": {"inMailbox": u.inbox},
                        "sort": [{"property": "receivedAt", "isAscending": false}],
                        "limit": 50, "calculateTotal": true}, "q"],
                    ["Email/get", {"accountId": u.acct, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                        "properties": META_PROPS, "bodyProperties": ["type", "disposition", "name"]}, "g"],
                ]))
            }),
        ),
        (
            "email_changes",
            Arc::new(move |u: &User, _| {
                req(
                    json!([["Email/changes", {"accountId": u.acct, "sinceState": u.since, "maxChanges": 500}, "0"]]),
                )
            }),
        ),
        ("email_get_body_cached", {
            // The same message every time: from the body cache after the first.
            let bp = body_props.clone();
            Arc::new(move |u: &User, _| {
                req(
                    json!([["Email/get", {"accountId": u.acct, "ids": [u.ids[0]], "properties": bp,
                    "fetchAllBodyValues": true}, "0"]]),
                )
            })
        }),
    ];

    for (name, make) in &scenarios {
        // Warm-up: every user's credential is verified and cached, the body cached.
        let mut warm = 0.0f64;
        for u in &users {
            warm = warm.max(load(std::slice::from_ref(u), 1, 5, make).await.p50);
        }
        // Slow methods get fewer samples, so a phase stays near ten seconds.
        let fit = |max: usize, min: usize, mult: f64| -> usize {
            ((10_000.0 * mult / warm.max(0.01)) as usize).clamp(min, max)
        };
        let (c1, c4, c16) = (fit(n1, 20, 1.0), fit(n16 / 2, 40, 2.0), fit(n16, 64, 4.0));
        m.insert(format!("{name}_samples_c16"), c16 as f64);
        let l1 = load(one, 1, c1, make).await;
        let l4 = load(one, 4, c4, make).await;
        let l16 = load(&users, 16, c16, make).await;
        record(&mut m, name, &[(1, l1), (4, l4), (16, l16)]);
    }

    // Body not cached: every request asks for a message nobody fetched yet.
    {
        let half = expected_inbox / 2;
        let bp = body_props.clone();
        let mk = move |start: usize| -> Maker {
            let bp = bp.clone();
            Arc::new(move |u: &User, i| {
                req(
                    json!([["Email/get", {"accountId": u.acct, "ids": [u.ids[half + start + i]],
                    "properties": bp, "fetchAllBodyValues": true}, "0"]]),
                )
            })
        };
        let (a, b, c16) = if quick { (20, 40, 80) } else { (100, 160, 320) };
        let l1 = load(one, 1, a, &mk(0)).await;
        let l4 = load(one, 4, b, &mk(a)).await;
        let l16 = load(&users, 16, c16, &mk(a + b)).await;
        record(
            &mut m,
            "email_get_body_uncached",
            &[(1, l1), (4, l4), (16, l16)],
        );
    }

    let mut users: Vec<User> = users
        .into_iter()
        .map(|u| Arc::try_unwrap(u).ok().unwrap())
        .collect();
    users.truncate(1);
    let User { mut c, ids, .. } = users.pop().unwrap();
    for id in &extra_ids {
        c.admin("DELETE", &format!("/api/admin/users/{id}"), None)
            .await;
    }

    // 6. Write path: flip $seen on 100 messages, one at a time.
    {
        let sample: Vec<String> = ids[half_of(&ids) - 100..half_of(&ids)].to_vec();
        let g = c
            .call(
                "Email/get",
                json!({"accountId": acct, "ids": sample, "properties": ["keywords"]}),
            )
            .await;
        let mut lat = Vec::new();
        for e in g["list"].as_array().unwrap() {
            let id = e["id"].as_str().unwrap();
            let seen = e["keywords"].get("$seen").is_some();
            let t = Instant::now();
            let r = c
                .call(
                    "Email/set",
                    json!({"accountId": acct, "update": {id: {"keywords/$seen": if seen { Value::Null } else { Value::Bool(true) }}}}),
                )
                .await;
            lat.push(t.elapsed().as_secs_f64() * 1000.0);
            assert!(r["updated"].get(id).is_some(), "{r}");
        }
        lat.sort_by(f64::total_cmp);
        eprintln!(
            "  email_set: p50 {:.2} p95 {:.2} p99 {:.2}",
            pct(&lat, 0.5),
            pct(&lat, 0.95),
            pct(&lat, 0.99)
        );
        m.insert("email_set_p50_ms".into(), pct(&lat, 0.5));
        m.insert("email_set_p95_ms".into(), pct(&lat, 0.95));
        m.insert("email_set_p99_ms".into(), pct(&lat, 0.99));
    }

    // 5. Push: APPEND in Dovecot -> StateChange on an open EventSource.
    {
        let stream = c
            .jmap_req(
                reqwest::Method::GET,
                "/jmap/eventsource?types=*&closeafter=no&ping=0",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(stream.status(), 200);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, String)>();
        let a = acct.clone();
        let reader = tokio::spawn(async move {
            let mut stream = stream;
            let mut buf = String::new();
            while let Ok(Some(chunk)) = stream.chunk().await {
                let now = Instant::now();
                buf.push_str(std::str::from_utf8(&chunk).unwrap());
                while let Some(pos) = buf.find('\n') {
                    let line: String = buf.drain(..=pos).collect();
                    let Some(data) = line.trim_end().strip_prefix("data: ") else {
                        continue;
                    };
                    let Ok(v) = serde_json::from_str::<Value>(data) else {
                        continue;
                    };
                    if let Some(s) = v["changed"][&a]["Email"].as_str() {
                        let _ = tx.send((now, s.to_owned()));
                    }
                }
            }
        });
        let mut imap = Imap::login(imap_addr, &big).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        while rx.try_recv().is_ok() {}
        let mut rng = Rng(42);
        let email = format!("{big}@bench.example.com");
        let mut lat = Vec::new();
        let mut missed = 0.0;
        for n in 0..30 {
            let raw = message(&mut rng, &email, 100_000 + n, "push");
            let mut buf = format!("APPEND INBOX () {{{}+}}\r\n", raw.len()).into_bytes();
            buf.extend_from_slice(&raw);
            let st = imap.cmd_raw(&buf).await;
            assert!(st.starts_with("OK"), "{st}");
            let t0 = Instant::now();
            match tokio::time::timeout(Duration::from_secs(30), rx.recv()).await {
                Ok(Some(ev)) => lat.push(ev.0.saturating_duration_since(t0).as_secs_f64() * 1000.0),
                // Counted, not fatal: the next sample may see this one's event.
                _ => missed += 1.0,
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            while rx.try_recv().is_ok() {}
        }
        reader.abort();
        lat.sort_by(f64::total_cmp);
        eprintln!(
            "  push: p50 {:.1} p95 {:.1} max {:.1}",
            pct(&lat, 0.5),
            pct(&lat, 0.95),
            lat.last().copied().unwrap_or_default()
        );
        m.insert("push_p50_ms".into(), pct(&lat, 0.5));
        m.insert("push_p95_ms".into(), pct(&lat, 0.95));
        m.insert("push_missed".into(), missed);
    }

    // 1b. Restart with one upstream.
    gw.stop().await;
    m.insert(
        "startup_1_upstream_ms".into(),
        probe_startup(bin, Some(&data_dir), &key).await,
    );
    let t = Instant::now();
    gw = Gateway::start(bin, &data_dir, port, &key);
    wait_healthz(port).await;
    c.wait_upstreams_ok(std::slice::from_ref(&acct), Duration::from_secs(120))
        .await;
    m.insert(
        "restart_1_upstream_ok_ms".into(),
        t.elapsed().as_secs_f64() * 1000.0,
    );

    // 2b. Ten upstreams connected and idle.
    let mut all = vec![acct.clone()];
    for u in &smalls {
        let up = c.admin("POST", "/api/admin/upstreams", Some(add(u))).await;
        all.push(up["id"].as_str().unwrap().to_owned());
    }
    c.wait_upstreams_ok(&all, Duration::from_secs(300)).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let st = stats(gw.pid());
    m.insert("rss_10_upstreams_idle_mb".into(), st.rss_mb);
    m.insert("private_10_upstreams_idle_mb".into(), st.private_mb);

    // 1c. Restart with ten upstreams.
    gw.stop().await;
    m.insert(
        "startup_10_upstreams_ms".into(),
        probe_startup(bin, Some(&data_dir), &key).await,
    );
    let t = Instant::now();
    gw = Gateway::start(bin, &data_dir, port, &key);
    wait_healthz(port).await;
    c.wait_upstreams_ok(&all, Duration::from_secs(300)).await;
    m.insert(
        "restart_10_upstreams_ok_ms".into(),
        t.elapsed().as_secs_f64() * 1000.0,
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    let st = stats(gw.pid());
    m.insert("rss_10_upstreams_restarted_mb".into(), st.rss_mb);
    m.insert("private_10_upstreams_restarted_mb".into(), st.private_mb);
    gw.stop().await;
    drop(gw);
    m
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dst = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dst);
        } else {
            std::fs::copy(e.path(), dst).unwrap();
        }
    }
}

/// Process start to /healthz 200 in milliseconds, on a copy of `data_dir`
/// (an empty directory when None); the probe is killed afterwards.
async fn probe_startup(bin: &Path, data_dir: Option<&Path>, key: &str) -> f64 {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("data");
    if let Some(d) = data_dir {
        copy_dir(d, &copy);
    }
    let port = free_port();
    let t = Instant::now();
    let gw = Gateway::spawn(bin, &copy, port, key, false);
    wait_healthz(port).await;
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    drop(gw);
    ms
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    czlmail_gateway::initapp::install_crypto_provider();
    let mut bins: Vec<(String, PathBuf)> = Vec::new();
    let mut reps = 3;
    let mut out: Option<PathBuf> = None;
    let mut merge: Vec<PathBuf> = Vec::new();
    let mut quick = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--bin" => {
                let v = args.next().unwrap();
                let (name, path) = v.split_once('=').expect("--bin name=path");
                bins.push((name.to_owned(), std::fs::canonicalize(path).unwrap()));
            }
            "--reps" => reps = args.next().unwrap().parse().unwrap(),
            "--out" => out = Some(args.next().unwrap().into()),
            "--merge" => merge.push(args.next().unwrap().into()),
            "--quick" => quick = true,
            "--bench" => {}
            _ => panic!("unknown argument {a}"),
        }
    }
    let imap_addr = std::env::var("GATEWAY_TEST_IMAP_ADDR").unwrap_or_default();
    if imap_addr.is_empty() || bins.is_empty() {
        eprintln!("gateway_compare: set GATEWAY_TEST_IMAP_ADDR and pass --bin name=path; skipped");
        return;
    }

    // runs[name] = list of metric maps.
    let mut runs: BTreeMap<String, Vec<BTreeMap<String, f64>>> = BTreeMap::new();
    for p in &merge {
        let v: BTreeMap<String, Vec<BTreeMap<String, f64>>> =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        for (k, r) in v {
            runs.entry(k).or_default().extend(r);
        }
    }
    for rep in 0..reps {
        for (name, bin) in &bins {
            eprintln!("run {} of {reps}: {name}", rep + 1);
            let m = run_once(bin, &imap_addr, quick).await;
            runs.entry(name.clone()).or_default().push(m);
            if let Some(o) = &out {
                std::fs::write(o, serde_json::to_string_pretty(&runs).unwrap()).unwrap();
            }
        }
    }

    let names: Vec<&String> = runs.keys().collect();
    let metrics: Vec<String> = runs
        .values()
        .flat_map(|r| r.iter().flat_map(|m| m.keys().cloned()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    print!("| metric |");
    for n in &names {
        print!(" {n} |");
    }
    println!();
    print!("| --- |");
    for _ in &names {
        print!(" --- |");
    }
    println!();
    for metric in metrics {
        print!("| {metric} |");
        for n in &names {
            let v: Vec<f64> = runs[*n]
                .iter()
                .filter_map(|m| m.get(&metric).copied())
                .collect();
            if v.is_empty() {
                print!(" - |");
            } else {
                print!(" {:.2} |", median(v));
            }
        }
        println!();
    }
}

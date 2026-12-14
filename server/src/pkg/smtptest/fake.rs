use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Decides the answer to each command ("MAIL", "RCPT", "DATA" for the end of
/// the message data, "AUTH", "EHLO", "QUIT", "CONNECT" for the greeting) with its
/// argument: a full reply line such as "550 5.1.1 unknown user", or "" for the
/// normal answer.
pub type ReplyFn = Arc<dyn Fn(String, String) -> BoxFuture<'static, String> + Send + Sync>;

/// A message the fake accepted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FakeMessage {
    pub from: String,
    pub to: Vec<String>,
    pub data: Vec<u8>,
}

#[derive(Default)]
struct State {
    reply: Option<ReplyFn>,
    messages: Vec<FakeMessage>,
    conns: usize,
    data_delay: Duration,
}

/// A scripted SMTP server on loopback for error paths Mailpit cannot produce
/// (refused recipients, 552, 421, 535). Plaintext, AUTH PLAIN and LOGIN. It
/// stops when dropped.
pub struct Fake {
    pub addr: String,
    state: Arc<Mutex<State>>,
    stop: CancellationToken,
}

/// Starts a fake server.
pub async fn new_fake() -> Fake {
    let ln = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("smtptest: listen: {e}"));
    let addr = ln
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|e| panic!("smtptest: listen: {e}"));
    let state: Arc<Mutex<State>> = Arc::default();
    let stop = CancellationToken::new();
    {
        let (state, stop) = (Arc::clone(&state), stop.clone());
        tokio::spawn(async move {
            loop {
                let conn = tokio::select! {
                    () = stop.cancelled() => return,
                    c = ln.accept() => match c {
                        Ok((c, _)) => c,
                        Err(_) => return,
                    },
                };
                let (state, stop) = (Arc::clone(&state), stop.clone());
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = serve(conn, state) => {}
                    }
                });
            }
        });
    }
    Fake { addr, state, stop }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn lock(s: &Mutex<State>) -> MutexGuard<'_, State> {
    s.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Fake {
    /// Sets the reply script.
    pub fn set_reply(&self, f: impl Fn(&str, &str) -> String + Send + Sync + 'static) {
        let f = Arc::new(f);
        self.set_reply_async(Arc::new(move |verb, arg| {
            let r = f(&verb, &arg);
            Box::pin(async move { r })
        }));
    }

    /// Sets a reply script that may wait (e.g. change a mailbox meanwhile).
    pub fn set_reply_async(&self, f: ReplyFn) {
        lock(&self.state).reply = Some(f);
    }

    /// Makes the server read message data slowly: it waits this long after each line.
    pub fn set_data_delay(&self, d: Duration) {
        lock(&self.state).data_delay = d;
    }

    /// The accepted messages.
    pub fn messages(&self) -> Vec<FakeMessage> {
        lock(&self.state).messages.clone()
    }

    /// How many connections were made.
    pub fn connections(&self) -> usize {
        lock(&self.state).conns
    }

    /// Host and port.
    pub fn host_port(&self) -> (String, u16) {
        let (h, p) = self.addr.rsplit_once(':').unwrap_or((&self.addr, "0"));
        (h.to_owned(), p.parse().unwrap_or_default())
    }
}

async fn reply(state: &Mutex<State>, verb: &str, arg: &str, def: &str) -> String {
    let f = lock(state).reply.clone();
    if let Some(f) = f {
        let r = f(verb.to_owned(), arg.to_owned()).await;
        if !r.is_empty() {
            return r;
        }
    }
    def.to_owned()
}

async fn serve(c: TcpStream, state: Arc<Mutex<State>>) {
    lock(&state).conns += 1;
    let (r, mut w) = c.into_split();
    let mut r = BufReader::new(r);
    macro_rules! send {
        ($line:expr) => {
            if w.write_all(format!("{}\r\n", $line).as_bytes())
                .await
                .is_err()
            {
                return;
            }
        };
    }
    let greet = reply(&state, "CONNECT", "", "220 fake.test ESMTP").await;
    send!(greet);
    if !greet.starts_with('2') {
        return;
    }
    let mut cur: Option<FakeMessage> = None;
    loop {
        let mut line = String::new();
        match r.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let line = line.trim_end_matches(['\r', '\n']);
        let (verb, arg) = line.split_once(' ').unwrap_or((line, ""));
        let verb = verb.to_ascii_uppercase();
        match verb.as_str() {
            "EHLO" | "HELO" => {
                let rep = reply(&state, "EHLO", arg, "").await;
                if !rep.is_empty() {
                    send!(rep);
                    continue;
                }
                send!("250-fake.test");
                send!("250-8BITMIME");
                send!("250 AUTH PLAIN LOGIN");
            }
            "AUTH" => {
                if arg.to_ascii_uppercase().starts_with("LOGIN") {
                    send!("334 VXNlcm5hbWU6");
                    let _ = r.read_line(&mut String::new()).await;
                    send!("334 UGFzc3dvcmQ6");
                    let _ = r.read_line(&mut String::new()).await;
                }
                send!(reply(&state, "AUTH", arg, "235 2.7.0 Authentication successful").await);
            }
            "MAIL" => {
                let rep = reply(&state, "MAIL", arg, "250 2.1.0 OK").await;
                if rep.starts_with('2') {
                    cur = Some(FakeMessage {
                        from: addr_of(arg),
                        ..FakeMessage::default()
                    });
                }
                send!(rep);
            }
            "RCPT" => {
                let rep = reply(&state, "RCPT", &addr_of(arg), "250 2.1.5 OK").await;
                if rep.starts_with('2')
                    && let Some(m) = &mut cur
                {
                    m.to.push(addr_of(arg));
                }
                send!(rep);
            }
            "DATA" => {
                send!("354 go ahead");
                let delay = lock(&state).data_delay;
                let mut buf = Vec::new();
                loop {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let mut l = Vec::new();
                    match r.read_until(b'\n', &mut l).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if l == b".\r\n" || l == b".\n" {
                        break;
                    }
                    let l = l.strip_prefix(b".").unwrap_or(&l);
                    buf.extend_from_slice(l);
                }
                let rep = reply(&state, "DATA", "", "250 2.0.0 queued").await;
                if rep.starts_with('2')
                    && let Some(mut m) = cur.take()
                {
                    m.data = buf;
                    lock(&state).messages.push(m);
                }
                cur = None;
                send!(rep);
            }
            "RSET" => {
                cur = None;
                send!("250 2.0.0 OK");
            }
            "NOOP" => send!("250 2.0.0 OK"),
            "QUIT" => {
                send!(reply(&state, "QUIT", "", "221 2.0.0 bye").await);
                return;
            }
            _ => send!("502 5.5.2 unknown command"),
        }
    }
}

/// The address of "FROM:<a@b> SIZE=1" / "TO:<a@b>".
fn addr_of(arg: &str) -> String {
    if let Some(i) = arg.find('<')
        && let Some(j) = arg[i..].find('>')
    {
        return arg[i + 1..i + j].to_owned();
    }
    arg.split_once(':')
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default()
}

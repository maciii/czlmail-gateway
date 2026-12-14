#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use super::flow_test::{after_sending, register_email_set, send_flow};
use super::harness_test::{HarnessOptions, args, new_harness};
use crate::service::upstream::{Error, ErrorKind};

// Exchange stores an appended draft again shortly after the APPEND when
// another client of the mailbox touches it: the message gets a new UID in
// Drafts and the old one is expunged. Here the server re-saves the draft while
// the SMTP DATA is accepted; the czlmail send flow must still file it in Sent.
#[tokio::test]
async fn send_files_draft_resaved_during_send() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    register_email_set(&h);
    h.fake.resave_on_data.store(true, Ordering::SeqCst);
    let resp = send_flow(&h, "resaved draft").await;
    assert_eq!(h.fake.sent.lock().unwrap().len(), 1, "sent");
    let draft_id = resp[0][1]["created"]["draft"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(resp.len() >= 3, "no implicit Email/set: {resp:?}");
    let up = args(&resp[2], "Email/set");
    assert!(
        up["updated"].get(&draft_id).is_some(),
        "implicit Email/set did not update {draft_id}: {up:?}"
    );
    after_sending(&h.fake, &draft_id).await;
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

// Clients rarely read the implicit Email/set: a sent message the gateway could
// not file leaves a line in the log.
#[tokio::test]
async fn failed_filing_is_logged() {
    let logs = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    register_email_set(&h);
    *h.fake.file_error.lock().unwrap() = Some(Error::new(
        ErrorKind::Rejected,
        "move",
        "1 message(s) stayed in their folder after 3 moves",
    ));
    let resp = send_flow(&h, "unfiled").await;
    let draft_id = resp[0][1]["created"]["draft"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let up = args(&resp[2], "Email/set");
    assert_eq!(
        up["notUpdated"][&draft_id]["type"], "invalidProperties",
        "implicit Email/set: {up:?}"
    );
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("onSuccess email change failed")
            && text.contains(&draft_id)
            && text.contains("invalidProperties"),
        "log:\n{text}"
    );
}

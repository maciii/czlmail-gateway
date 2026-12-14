#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::Value;

use super::push_payload::build_email_pushes;
use super::push_test::{INBOX_ID, new_mail, parse_mail_notice};
use super::*;

#[test]
fn test_email_push_sizing() {
    let props: Vec<String> = ["id", "from", "subject", "preview"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mail = |i: usize, preview: &str| {
        new_mail(
            &format!("e{i}"),
            INBOX_ID,
            "Bob",
            "bob@example.net",
            &format!("Subject {i}"),
            preview,
        )
    };

    // Small messages share one EmailPush.
    let (m1, m2) = (mail(1, "a"), mail(2, "b"));
    let out = build_email_pushes("a1", "s9", &[&m1, &m2], &props, 2600);
    assert_eq!(out.len(), 1, "pushes");
    let n = parse_mail_notice(&out[0], "s2").unwrap();
    assert!(
        n.action_id == "s2~a1/e1" && n.body.ends_with("另有 1 封新邮件"),
        "notice {n:?}"
    );

    // Many messages are split; every push fits and none is lost.
    let many: Vec<NewMail> = (0..40).map(|i| mail(i, &"p".repeat(200))).collect();
    let refs: Vec<&NewMail> = many.iter().collect();
    let out = build_email_pushes("a1", "", &refs, &props, 2600);
    let mut total = 0;
    for b in &out {
        assert!(b.len() <= 2600, "push of {} bytes", b.len());
        let p: Value = serde_json::from_slice(b).unwrap();
        assert!(p["state"].is_null(), "state should be null when unknown");
        assert!(p.as_object().unwrap().contains_key("state"));
        total += p["emails"].as_array().unwrap().len();
    }
    assert!(
        out.len() >= 2 && total == 40,
        "{} pushes, {total} emails",
        out.len()
    );

    // A message too large alone keeps the longest prefix of properties that fits.
    let big = mail(1, &"长".repeat(2000));
    let out = build_email_pushes("a1", "", &[&big], &props, 2600);
    assert!(
        out.len() == 1 && out[0].len() <= 2600,
        "pushes {}",
        out.len()
    );
    let n = parse_mail_notice(&out[0], "").unwrap();
    assert!(
        n.title == "Bob" && n.body == "Subject 1" && n.action_id == "a1/e1",
        "truncated notice {n:?} from {}",
        String::from_utf8_lossy(&out[0])
    );
}

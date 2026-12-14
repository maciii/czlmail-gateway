//! Push message bodies (before encryption).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use super::{NewMail, go_marshal};

type EmailObject<'a> = BTreeMap<&'a str, &'a Value>;

#[derive(Serialize)]
struct EmailPush<'a> {
    #[serde(rename = "@type")]
    type_: &'static str,
    #[serde(rename = "accountId")]
    account_id: &'a str,
    emails: &'a [EmailObject<'a>],
    state: Option<&'a str>,
}

/// Turns one account's new messages into EmailPush bodies of at most budget
/// bytes (draft-ietf-jmap-emailpush §4). Messages are batched while they fit; a
/// message that does not fit even alone keeps the longest prefix of props that
/// fits, so the most important properties survive.
pub(crate) fn build_email_pushes(
    account_id: &str,
    state: &str,
    mails: &[&NewMail],
    props: &[String],
    budget: usize,
) -> Vec<Vec<u8>> {
    let st = (!state.is_empty()).then_some(state);
    let encode = |emails: &[EmailObject<'_>]| -> Vec<u8> {
        go_marshal(&EmailPush {
            type_: "EmailPush",
            account_id,
            emails,
            state: st,
        })
        .unwrap_or_default()
    };

    let mut out = Vec::new();
    let mut batch: Vec<EmailObject<'_>> = Vec::new();
    for m in mails {
        let full = pick_properties(m, props, props.len());
        batch.push(full.clone());
        if encode(&batch).len() <= budget {
            continue;
        }
        batch.pop();
        if !batch.is_empty() {
            out.push(encode(&batch));
            batch.clear();
        }
        let mut obj = full;
        if encode(std::slice::from_ref(&obj)).len() > budget {
            // Alone and still too large: add properties in priority order until one overflows.
            let mut n = 0;
            while n < props.len() && encode(&[pick_properties(m, props, n + 1)]).len() <= budget {
                n += 1;
            }
            obj = pick_properties(m, props, n);
        }
        batch.push(obj);
    }
    if !batch.is_empty() {
        out.push(encode(&batch));
    }
    out
}

/// The first n requested properties the message has.
fn pick_properties<'a>(m: &'a NewMail, props: &'a [String], n: usize) -> EmailObject<'a> {
    props
        .iter()
        .take(n)
        .filter_map(|p| m.email.get(p).map(|v| (p.as_str(), v)))
        .collect()
}

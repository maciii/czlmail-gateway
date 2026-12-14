use serde_json::Value;
use serde_json::value::RawValue;

use super::push_types::MAX_FILTER_DEPTH;
use super::{EmailAddress, NewMail};

/// A parsed RFC 8621 Email/query filter restricted to the conditions push
/// supports (EMAIL_PUSH_FILTER_CONDITIONS).
#[derive(Debug, Default)]
pub(crate) struct EmailFilter {
    /// "AND", "OR", "NOT"; empty for a condition.
    operator: String,
    conditions: Vec<EmailFilter>,

    in_mailbox: Option<String>,
    in_mailbox_other_than: Option<Vec<String>>,
    has_keyword: Option<String>,
    not_keyword: Option<String>,
    from: Option<String>,
    to: Option<String>,
    cc: Option<String>,
    bcc: Option<String>,
    subject: Option<String>,
}

/// Parses and validates a stored filter; None (or null) matches every message.
pub(crate) fn parse_email_filter(raw: Option<&RawValue>) -> Result<Option<EmailFilter>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let v: Value = serde_json::from_str(raw.get()).map_err(|_| "a filter must be an object")?;
    parse_email_filter_value(&v)
}

/// Parses and validates a filter; null matches every message.
pub(crate) fn parse_email_filter_value(v: &Value) -> Result<Option<EmailFilter>, String> {
    if v.is_null() {
        return Ok(None);
    }
    parse_filter_node(v, 1).map(Some)
}

/// A JSON string as Go decodes it into a string: null leaves it empty.
fn go_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some(String::new()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn parse_filter_node(v: &Value, depth: usize) -> Result<EmailFilter, String> {
    if depth > MAX_FILTER_DEPTH {
        return Err(format!(
            "the filter is nested deeper than {MAX_FILTER_DEPTH}"
        ));
    }
    let Value::Object(obj) = v else {
        return Err("a filter must be an object".to_string());
    };
    if let Some(op) = obj.get("operator") {
        let operator = match go_string(op) {
            Some(o) if matches!(o.as_str(), "AND" | "OR" | "NOT") => o,
            _ => return Err("operator must be AND, OR or NOT".to_string()),
        };
        let conds = match obj.get("conditions") {
            Some(Value::Array(c)) if !c.is_empty() => c,
            _ => return Err("conditions must be a non-empty array".to_string()),
        };
        if let Some(k) = obj
            .keys()
            .find(|k| k.as_str() != "operator" && k.as_str() != "conditions")
        {
            return Err(format!("unknown filter operator property {k:?}"));
        }
        let mut f = EmailFilter {
            operator,
            ..EmailFilter::default()
        };
        for c in conds {
            f.conditions.push(parse_filter_node(c, depth + 1)?);
        }
        return Ok(f);
    }

    let mut f = EmailFilter::default();
    for (k, v) in obj {
        let str_field = |name: &str| go_string(v).ok_or_else(|| format!("{name} must be a string"));
        match k.as_str() {
            "inMailbox" => f.in_mailbox = Some(str_field(k)?),
            "inMailboxOtherThan" => {
                f.in_mailbox_other_than = match v {
                    Value::Null => None,
                    Value::Array(items) => Some(
                        items
                            .iter()
                            .map(|i| i.as_str().map(str::to_string))
                            .collect::<Option<Vec<_>>>()
                            .ok_or("inMailboxOtherThan must be an array of ids")?,
                    ),
                    _ => return Err("inMailboxOtherThan must be an array of ids".to_string()),
                }
            }
            "hasKeyword" => f.has_keyword = Some(str_field(k)?),
            "notKeyword" => f.not_keyword = Some(str_field(k)?),
            "from" => f.from = Some(str_field(k)?),
            "to" => f.to = Some(str_field(k)?),
            "cc" => f.cc = Some(str_field(k)?),
            "bcc" => f.bcc = Some(str_field(k)?),
            "subject" => f.subject = Some(str_field(k)?),
            _ => return Err(format!("unsupported filter condition {k:?}")),
        }
    }
    Ok(f)
}

impl EmailFilter {
    /// Reports whether the message satisfies the filter.
    pub(crate) fn matches(&self, m: &NewMail) -> bool {
        match self.operator.as_str() {
            "AND" => return self.conditions.iter().all(|c| c.matches(m)),
            "OR" => return self.conditions.iter().any(|c| c.matches(m)),
            "NOT" => return !self.conditions.iter().any(|c| c.matches(m)),
            _ => {}
        }
        // A condition: every given property must match (RFC 8621 §4.4.1).
        if let Some(mb) = &self.in_mailbox
            && !m.mailbox_ids.contains(mb)
        {
            return false;
        }
        if let Some(others) = &self.in_mailbox_other_than
            && !m.mailbox_ids.iter().any(|id| !others.contains(id))
        {
            return false;
        }
        if let Some(k) = &self.has_keyword
            && !has_keyword(&m.keywords, k)
        {
            return false;
        }
        if let Some(k) = &self.not_keyword
            && has_keyword(&m.keywords, k)
        {
            return false;
        }
        for (want, list) in [
            (&self.from, &m.from),
            (&self.to, &m.to),
            (&self.cc, &m.cc),
            (&self.bcc, &m.bcc),
        ] {
            if let Some(w) = want
                && !addresses_contain(list, w)
            {
                return false;
            }
        }
        if let Some(s) = &self.subject
            && !contains_fold(&m.subject, s)
        {
            return false;
        }
        true
    }
}

/// Compares keywords case-insensitively, as RFC 8621 keywords are.
fn has_keyword(keywords: &[String], k: &str) -> bool {
    let k = k.to_lowercase();
    keywords.iter().any(|x| x.to_lowercase() == k)
}

/// Looks for text in the addresses' "name <email>" form, case-insensitively.
fn addresses_contain(list: &[EmailAddress], text: &str) -> bool {
    list.iter()
        .any(|a| contains_fold(&format!("{} <{}>", a.name, a.email), text))
}

fn contains_fold(s: &str, sub: &str) -> bool {
    s.to_lowercase().contains(&sub.trim().to_lowercase())
}

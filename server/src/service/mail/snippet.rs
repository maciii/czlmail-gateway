use serde_json::Value;

/// Escapes text for HTML: & < > ' ".
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&#39;"),
            '"' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    out
}

/// HTML-escapes s and wraps every occurrence of a term in `<mark>` (RFC 8621
/// §5.1). It returns null when no term occurs.
pub(super) fn highlight(s: &str, terms: &[String]) -> Value {
    if s.is_empty() || terms.is_empty() {
        return Value::Null;
    }
    let mut lower = s.to_lowercase();
    let mut exact = false;
    if lower.len() != s.len() {
        // Case mapping changed byte lengths: match exactly so offsets line up.
        lower = s.to_string();
        exact = true;
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for t in terms {
        let mut lt = t.trim().to_string();
        if !exact {
            lt = lt.to_lowercase();
        }
        if lt.is_empty() {
            continue;
        }
        let mut i = 0;
        while let Some(j) = lower[i..].find(&lt) {
            spans.push((i + j, i + j + lt.len()));
            i += j + lt.len();
        }
    }
    if spans.is_empty() {
        return Value::Null;
    }
    // Merge overlapping spans, in order.
    spans.sort_by_key(|s| s.0);
    let mut b = String::new();
    let mut pos = 0;
    for (mut from, to) in spans {
        if from < pos {
            if to <= pos {
                continue;
            }
            from = pos;
        }
        if to > s.len() || !s.is_char_boundary(from) || !s.is_char_boundary(to) {
            break;
        }
        b.push_str(&escape_html(&s[pos..from]));
        b.push_str("<mark>");
        b.push_str(&escape_html(&s[from..to]));
        b.push_str("</mark>");
        pos = to;
    }
    b.push_str(&escape_html(&s[pos..]));
    Value::String(b)
}

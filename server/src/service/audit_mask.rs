use serde_json::Value;

const MASKED_VALUE: &str = "***";
const MAX_PARAMS_BYTES: usize = 2048;

/// Mark a JSON field as secret when its name contains one of them.
const SECRET_KEY_WORDS: [&str; 6] = [
    "password",
    "secret",
    "token",
    "key",
    "credential",
    "authorization",
];

/// Decides by name. "key" alone is too broad (setting keys, keyword), so it only matches
/// as "key", "*_key", "*apikey" and "*privatekey".
fn is_secret_key(name: &str) -> bool {
    let n = name.to_lowercase();
    SECRET_KEY_WORDS.iter().any(|w| {
        if *w == "key" {
            n == "key" || n.ends_with("_key") || n.ends_with("apikey") || n.ends_with("privatekey")
        } else {
            n.contains(w)
        }
    })
}

/// Turns a JSON request body into the audit summary: values of secret fields become
/// "***" at any depth, and the result is cut to 2 KiB. A body that is not JSON is
/// recorded only by size.
pub fn mask_params(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let Ok(mut v) = serde_json::from_slice::<Value>(body) else {
        return format!(r#"{{"_unparsed_bytes":{}}}"#, body.len());
    };
    mask_value(&mut v);
    let mut out = String::new();
    write_go_json(&v, &mut out);
    if out.len() > MAX_PARAMS_BYTES {
        let mut cut = MAX_PARAMS_BYTES;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push('…');
    }
    out
}

fn mask_value(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                if is_secret_key(k) {
                    if !val.is_null() && val.as_str() != Some("") {
                        *val = Value::String(MASKED_VALUE.to_owned());
                    }
                    continue;
                }
                mask_value(val);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(mask_value),
        _ => {}
    }
}

/// Writes `v` as Go's encoding/json does after decoding into `any`: object keys sorted,
/// every number a float64, and `<`, `>`, `&`, U+2028, U+2029 escaped in strings.
fn write_go_json(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&go_float(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => write_go_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_go_json(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            // serde_json's map is ordered by key bytes, like Go's sorted map keys.
            out.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_go_string(k, out);
                out.push(':');
                write_go_json(x, out);
            }
            out.push('}');
        }
    }
}

fn write_go_string(s: &str, out: &mut String) {
    let quoted = serde_json::to_string(s).unwrap_or_default();
    for c in quoted.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
}

/// strconv.FormatFloat(f, 'f' or 'e', -1, 64) as encoding/json chooses between them.
fn go_float(f: f64) -> String {
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        // Shortest digits, exponent with a sign and at least one digit: 1e+21, 1e-7.
        let s = format!("{f:e}");
        return match s.split_once('e') {
            Some((m, e)) if !e.starts_with('-') => format!("{m}e+{e}"),
            _ => s,
        };
    }
    format!("{f}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_params_cases() {
        let cases = [
            (
                r#"{"email":"a@example.com","password":"hunter2hunter2"}"#,
                r#"{"email":"a@example.com","password":"***"}"#,
            ),
            (
                r#"{"token":"abc","email":"a@b.c","name":"x","currentPassword":"1"}"#,
                r#"{"currentPassword":"***","email":"a@b.c","name":"x","token":"***"}"#,
            ),
            (
                r#"{"oauth":{"client_secret":"s","api_key":"k","keyword":"kept"}}"#,
                r#"{"oauth":{"api_key":"***","client_secret":"***","keyword":"kept"}}"#,
            ),
            (
                r#"{"site.registration_open":true}"#,
                r#"{"site.registration_open":true}"#,
            ),
            (r#"[{"newPassword":"x"}]"#, r#"[{"newPassword":"***"}]"#),
            ("not json", r#"{"_unparsed_bytes":8}"#),
            ("", ""),
        ];
        for (input, want) in cases {
            assert_eq!(mask_params(input.as_bytes()), want, "{input}");
        }
    }

    #[test]
    fn go_encoding_details() {
        assert_eq!(
            mask_params(
                br#"{"n":1.0,"big":1e21,"small":1e-7,"x":0.5,"s":"<a&b>","pw":null,"key":""}"#
            ),
            r#"{"big":1e+21,"key":"","n":1,"pw":null,"s":"\u003ca\u0026b\u003e","small":1e-7,"x":0.5}"#
        );
        assert_eq!(mask_params(br#"{"secret":{"a":1}}"#), r#"{"secret":"***"}"#);
        let long = format!(r#"{{"a":"{}"}}"#, "x".repeat(3000));
        let got = mask_params(long.as_bytes());
        assert!(got.ends_with('…') && got.len() == MAX_PARAMS_BYTES + '…'.len_utf8());
    }
}

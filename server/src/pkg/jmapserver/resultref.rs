use serde::Deserialize;
use serde_json::{Map, Value};

use super::api::{Invocation, is_reference_key};
use super::method::MethodError;

#[derive(Deserialize)]
struct ResultReference {
    #[serde(rename = "resultOf", default)]
    result_of: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
}

/// Replaces every "#arg" with the value its ResultReference points at
/// (RFC 8620 §3.7) and returns the arguments as a JSON object.
pub(crate) fn resolve_references(
    args: &Map<String, Value>,
    done: &[Invocation],
) -> Result<Map<String, Value>, MethodError> {
    let mut out = Map::new();
    for (k, v) in args {
        if !is_reference_key(k) {
            out.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in args {
        if !is_reference_key(k) {
            continue;
        }
        let name = &k[1..];
        if args.contains_key(name) {
            return Err(MethodError::invalid_arguments(format!(
                "both {name} and {k} are given"
            )));
        }
        let r = match ResultReference::deserialize(v) {
            Ok(r) if !r.result_of.is_empty() && !r.name.is_empty() => r,
            _ => {
                return Err(MethodError::invalid_result_reference(format!(
                    "{k} is not a ResultReference"
                )));
            }
        };
        let val = evaluate(&r, done)
            .map_err(|e| MethodError::invalid_result_reference(format!("{k}: {e}")))?;
        out.insert(name.to_string(), val);
    }
    Ok(out)
}

fn evaluate(r: &ResultReference, done: &[Invocation]) -> Result<Value, String> {
    // The first response with this call id decides; an error response or an
    // implicit response with another name makes the reference invalid.
    let Some(inv) = done.iter().find(|inv| inv.call_id == r.result_of) else {
        return Err(format!("no response with call id {}", r.result_of));
    };
    if inv.name != r.name {
        return Err(format!(
            "response {} is {}, not {}",
            r.result_of, inv.name, r.name
        ));
    }
    eval_pointer(&inv.args, &r.path)
}

/// Applies a JSON Pointer (RFC 6901) with JMAP's "*" extension: on an array,
/// "*" applies the rest of the pointer to every item and concatenates the
/// results, flattening results that are arrays themselves.
pub(crate) fn eval_pointer(doc: &Value, path: &str) -> Result<Value, String> {
    if path.is_empty() {
        return Ok(doc.clone());
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err("path must start with /".to_string());
    };
    let tokens: Vec<String> = rest
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect();
    walk(doc, &tokens)
}

fn walk(v: &Value, tokens: &[String]) -> Result<Value, String> {
    let Some((t, rest)) = tokens.split_first() else {
        return Ok(v.clone());
    };
    match v {
        Value::Object(m) => match m.get(t) {
            Some(child) => walk(child, rest),
            None => Err(format!("no member {t:?}")),
        },
        Value::Array(items) => {
            if t == "*" {
                let mut out = Vec::new();
                for item in items {
                    match walk(item, rest)? {
                        Value::Array(arr) => out.extend(arr),
                        r => out.push(r),
                    }
                }
                return Ok(Value::Array(out));
            }
            let i = array_index(t, items.len())?;
            match items.get(i) {
                Some(item) => walk(item, rest),
                None => Err(format!("array index {t:?} out of range")),
            }
        }
        _ => Err(format!("cannot apply {t:?} to a scalar")),
    }
}

fn array_index(t: &str, n: usize) -> Result<usize, String> {
    if t.is_empty() || (t.len() > 1 && t.starts_with('0')) {
        return Err(format!("bad array index {t:?}"));
    }
    match t.parse::<usize>() {
        Ok(i) if i < n => Ok(i),
        _ => Err(format!("array index {t:?} out of range")),
    }
}

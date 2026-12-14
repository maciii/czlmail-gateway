//! RFC 8620 result references for the in-memory read adapter.
use super::MAX_BODY;
use serde_json::{Map, Value, json};
use std::io::{self, Write};

pub(super) fn resolve(mut args: Map<String, Value>, done: &[Value]) -> Result<Value, Value> {
    let mut budget = Budget(MAX_BODY);
    let mut out = Map::new();
    for key in args
        .keys()
        .filter(|key| key.starts_with('#') && key.len() > 1)
    {
        let name = &key[1..];
        if args.contains_key(name) {
            return Err(
                json!({"type":"invalidArguments","description":format!("both {name} and {key} are given")}),
            );
        }
        let reference = &args[key];
        let id = reference["resultOf"].as_str().unwrap_or("");
        let method = reference["name"].as_str().unwrap_or("");
        let path = match &reference["path"] {
            Value::Null => Some(""),
            v => v.as_str(),
        };
        let invalid =
            |detail: String| json!({"type":"invalidResultReference","description":detail});
        let Some(path) = path.filter(|_| !id.is_empty() && !method.is_empty()) else {
            return Err(invalid(format!("{key} is not a ResultReference")));
        };
        let prev = done
            .iter()
            .find(|v| v[2] == id)
            .ok_or_else(|| invalid(format!("{key}: no response with call id {id}")))?;
        if prev[0] != method {
            let actual = prev[0].as_str().unwrap_or_default();
            return Err(invalid(format!(
                "{key}: response {id} is {actual}, not {method}"
            )));
        }
        let val = pointer(&prev[1], path, &mut budget).map_err(|err| match err {
            Failure::Pointer(msg) => invalid(format!("{key}: {msg}")),
            Failure::TooLarge => json!({"type":"requestTooLarge"}),
        })?;
        out.insert(name.to_owned(), val);
    }
    args.retain(|key, _| !key.starts_with('#') || key.len() == 1);
    out.append(&mut args);
    Ok(Value::Object(out))
}

// Do not turn a tiny chain of echoes into an unbounded expanded argument list.
// This is a harness guard, not a production policy.
struct Budget(usize);
impl Write for Budget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("fixture limit"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
enum Failure {
    Pointer(String),
    TooLarge,
}
fn copy(v: &Value, budget: &mut Budget) -> Result<Value, Failure> {
    serde_json::to_writer(budget, v).map_err(|_| Failure::TooLarge)?;
    Ok(v.clone())
}

fn pointer<'a>(doc: &'a Value, path: &str, budget: &mut Budget) -> Result<Value, Failure> {
    if path.is_empty() {
        return copy(doc, budget);
    }
    let path = path
        .strip_prefix('/')
        .ok_or_else(|| Failure::Pointer("path must start with /".into()))?;
    let mut current = vec![doc];
    let mut flatten = false;
    for raw in path.split('/') {
        let key = raw.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::<&'a Value>::new();
        for value in current {
            let v = match value {
                Value::Object(obj) => obj
                    .get(&key)
                    .ok_or_else(|| Failure::Pointer(format!("no member {key:?}")))?,
                Value::Array(values) if key == "*" => {
                    flatten = true;
                    next.extend(values);
                    continue;
                }
                Value::Array(values) => {
                    if key.is_empty() || (key.len() > 1 && key.starts_with('0')) {
                        return Err(Failure::Pointer(format!("bad array index {key:?}")));
                    }
                    key.parse::<i64>()
                        .ok()
                        .and_then(|n| usize::try_from(n).ok())
                        .and_then(|n| values.get(n))
                        .ok_or_else(|| {
                            Failure::Pointer(format!("array index {key:?} out of range"))
                        })?
                }
                _ => {
                    return Err(Failure::Pointer(format!(
                        "cannot apply {key:?} to a scalar"
                    )));
                }
            };
            next.push(v);
        }
        current = next;
    }
    if !flatten {
        return copy(current[0], budget);
    }
    let mut result = Vec::new();
    for v in current {
        if let Value::Array(arr) = v {
            for item in arr {
                result.push(copy(item, budget)?);
            }
        } else {
            result.push(copy(v, budget)?);
        }
    }
    Ok(Value::Array(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_budget_stops_before_copy() {
        let doc = json!({"a":"abcd"});
        assert!(matches!(
            pointer(&doc, "/a", &mut Budget(5)),
            Err(Failure::TooLarge)
        ));
        assert!(matches!(pointer(&doc,"/a",&mut Budget(6)),Ok(Value::String(s)) if s=="abcd"));
    }

    #[test]
    fn preserve_first_response_with_matching_call_id() {
        let args = json!({"#x":{"resultOf":"1","name":"Core/echo","path":"/a"}});
        let done = json!([["error",{"type":"unknownMethod"},"1"],["Core/echo",{"a":1},"1"]]);
        let error =
            resolve(args.as_object().unwrap().clone(), done.as_array().unwrap()).unwrap_err();
        assert_eq!(
            error["description"],
            "#x: response 1 is error, not Core/echo"
        );
    }
}

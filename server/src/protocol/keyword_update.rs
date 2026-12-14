//! Transport-neutral port of the one-message keyword-only Email/set sequence.
//! No router, bearer/session parsing, network, database opening, or provider
//! implementation is registered here.
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub enum KeywordWorkerError {
    Missing,
    Refused,
    Unavailable,
    Storage,
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeywordChange {
    pub add: Vec<String>,
    pub remove: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeywordSetResult {
    pub old_state: String,
    pub new_state: String,
    pub problem: Option<KeywordObjectError>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeywordObjectError {
    NotFound,
    Refused,
    Invalid {
        property: String,
        description: &'static str,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeywordMethodError {
    StateMismatch,
    Unsupported,
    Worker(KeywordWorkerError),
}

/// Implement only after trusted session/account resolution. The port must be
/// bound to one owned, ready index; never derive its scope from a keyword or
/// client identifier. A real implementation must coordinate the legacy
/// provider's acknowledgment and its subsequent local commit, rather than
/// reporting success for an SQLite-only write.
pub trait ScopedKeywordPort {
    fn email_state(&mut self) -> Result<String, KeywordWorkerError>;
    fn online(&mut self) -> Result<(), KeywordWorkerError>;
    fn current_keywords(
        &mut self,
        message: &str,
    ) -> Result<Option<BTreeSet<String>>, KeywordWorkerError>;
    fn apply_acknowledged(
        &mut self,
        message: &str,
        change: &KeywordChange,
    ) -> Result<(), KeywordWorkerError>;
}

/// A single existing message, no create, destroy, moves or created-id aliases.
/// Do not use this as an account ownership check or as a multi-object
/// transaction. Outages and durability are the chosen provider's responsibility.
pub fn apply_keyword_update(
    port: &mut impl ScopedKeywordPort,
    message: &str,
    if_in_state: Option<&str>,
    patch: &Map<String, Value>,
) -> Result<KeywordSetResult, KeywordMethodError> {
    let worker = KeywordMethodError::Worker;
    let old = port.email_state().map_err(worker)?;
    if if_in_state.is_some_and(|expected| expected != old.as_str()) {
        return Err(KeywordMethodError::StateMismatch);
    }
    port.online().map_err(worker)?;
    let current = port.current_keywords(message).map_err(worker)?;
    let problem = if let Some(current) = current {
        match patch_keywords(&current, patch) {
            Ok(next) => {
                let change = KeywordChange {
                    add: next.difference(&current).cloned().collect(),
                    remove: current.difference(&next).cloned().collect(),
                };
                if change.add.is_empty() && change.remove.is_empty() {
                    None
                } else {
                    match port.apply_acknowledged(message, &change) {
                        Ok(()) => None,
                        Err(KeywordWorkerError::Missing) => Some(KeywordObjectError::NotFound),
                        Err(KeywordWorkerError::Refused) => Some(KeywordObjectError::Refused),
                        Err(e) => return Err(worker(e)),
                    }
                }
            }
            Err(PatchError::Invalid(e)) => Some(e),
            Err(PatchError::Unsupported) => return Err(KeywordMethodError::Unsupported),
        }
    } else {
        Some(KeywordObjectError::NotFound)
    };
    let new_state = port.email_state().map_err(worker)?;
    Ok(KeywordSetResult {
        old_state: old,
        new_state,
        problem,
    })
}

enum PatchError {
    Invalid(KeywordObjectError),
    Unsupported,
}
pub(super) fn valid_keyword(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 255
        && k.bytes()
            .all(|c| (0x21..0x7f).contains(&c) && !b"()]{%*\"\\".contains(&c))
}
fn patch_keywords(
    old: &BTreeSet<String>,
    patch: &Map<String, Value>,
) -> Result<BTreeSet<String>, PatchError> {
    let invalid = |p: &str, description: &'static str| {
        PatchError::Invalid(KeywordObjectError::Invalid {
            property: p.into(),
            description,
        })
    };
    let mut out = old.clone();
    if let Some(value) = patch.get("keywords") {
        out.clear();
        if !value.is_null() {
            let m = value
                .as_object()
                .ok_or_else(|| invalid("keywords", "keywords must be an object of true values"))?;
            for (k, v) in m {
                if !v.is_boolean() && !v.is_null() {
                    return Err(invalid(
                        "keywords",
                        "keywords must be an object of true values",
                    ));
                }
                if v != true || !valid_keyword(k) {
                    return Err(invalid("keywords", "invalid keyword"));
                }
                out.insert(k.to_ascii_lowercase());
            }
        }
    }
    let mut touched = BTreeSet::new();
    for (path, v) in patch {
        if path == "keywords" {
            continue;
        }
        let Some(pointer) = path.strip_prefix("keywords/") else {
            return Err(PatchError::Unsupported);
        };
        let key = pointer.replace("~1", "/").replace("~0", "~");
        if !valid_keyword(&key) {
            return Err(invalid(path, "invalid keyword"));
        }
        let key = key.to_ascii_lowercase();
        // The original orders whole replacements first; conflicting pointers
        // into the same normalized key are outside this port's scope.
        if !touched.insert(key.clone()) {
            return Err(PatchError::Unsupported);
        }
        match v {
            Value::Bool(true) => {
                out.insert(key);
            }
            Value::Null | Value::Bool(false) => {
                out.remove(&key);
            }
            _ => {
                return Err(invalid(
                    path,
                    "a keyword is set with true and removed with null",
                ));
            }
        }
    }
    Ok(out)
}

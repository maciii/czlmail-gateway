//! Original Thread/get; never does live provider reads or rewrites IDs.
use super::{
    catalog::Scope,
    mailbox::{decode_error, strings},
};
use crate::mailindex::{Error, metadata::MAX_IDS};
use serde_json::{Value, json};
use std::collections::HashSet;

pub(super) fn get(scope: &mut Scope<'_>, args: Value) -> Result<Value, Value> {
    if !args["accountId"].is_null() && !args["accountId"].is_string() {
        return Err(decode_error(&args["accountId"], "accountId", "string"));
    }
    // The old decoder validates both types before testing the IDs limit.
    let ids = strings(&args, "ids")?;
    let props = strings(&args, "properties")?;
    let Some(ids) = ids.filter(|ids| ids.len() <= MAX_IDS) else {
        return Err(json!({"type":"requestTooLarge"}));
    };
    let mut email_ids = props.is_none();
    if let Some(props) = props {
        for property in props {
            let name = property.as_str().unwrap_or_default();
            match name {
                "emailIds" => email_ids = true,
                "id" => {}
                _ => {
                    return Err(
                        json!({"type":"invalidArguments","description":format!("unknown property {name:?}")}),
                    );
                }
            }
        }
    }
    let index = scope.lookup(&args["accountId"])?;
    let account = args["accountId"].as_str().unwrap_or_default();
    let mut seen = HashSet::new();
    // Unlike Mailbox/get and Email/get, Go Thread/get consumes IDs directly,
    // without interpreting a #creationId in the request.
    let ids = ids
        .iter()
        .map(|v| v.as_str().unwrap_or_default())
        .filter(|&id| seen.insert(id))
        .collect::<Vec<_>>();
    let mut snap = index
        .thread_members(&ids)
        .map_err(|e| Error::Storage(e).method_error())?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        if let Some(members) = snap.members.remove(id) {
            list.push(if email_ids {
                json!({"id":id,"emailIds":members})
            } else {
                json!({"id":id})
            });
        } else {
            not_found.push(id);
        }
    }
    Ok(json!({"accountId":account,"state":snap.state,"list":list,"notFound":not_found}))
}

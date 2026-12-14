use crate::pkg::imapc::ListEntry;

/// Maps RFC 6154 attributes to JMAP roles.
fn special_use(attr: &str) -> Option<&'static str> {
    Some(match attr.to_lowercase().as_str() {
        "\\all" => "all",
        "\\archive" => "archive",
        "\\drafts" => "drafts",
        "\\flagged" => "flagged",
        "\\junk" => "junk",
        "\\sent" => "sent",
        "\\trash" => "trash",
        "\\important" => "important",
        _ => return None,
    })
}

/// Common folder names when the server has no SPECIAL-USE, matched on the last
/// path segment, lower-cased.
fn role_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "sent" | "sent items" | "sent messages" | "sent mail" | "已发送" | "已发送邮件"
        | "gesendet" | "envoyés" => "sent",
        "drafts" | "draft" | "草稿" | "草稿箱" | "entwürfe" | "brouillons" => "drafts",
        "trash" | "deleted" | "deleted items" | "deleted messages" | "bin" | "已删除"
        | "已删除邮件" | "papierkorb" | "corbeille" => "trash",
        "junk" | "spam" | "junk e-mail" | "junk email" | "垃圾邮件" | "垃圾箱" => "junk",
        "archive" | "archives" | "归档" | "存档" | "archiv" => "archive",
        _ => return None,
    })
}

// Strength of a role guess, strongest first.
const ROLE_BY_ATTR: u8 = 0;
const ROLE_BY_TOP_NAME: u8 = 1;
const ROLE_BY_NESTED_NAME: u8 = 2;

/// Gives each folder of a LIST its JMAP role, at most one folder per role (RFC
/// 8621 2): SPECIAL-USE attributes claim first, then top-level folder names,
/// then nested ones (a user's "Inbox/Archive" next to Exchange's "Archive"),
/// each in LIST order.
pub(super) fn assign_roles(list: &[&ListEntry]) -> Vec<String> {
    let mut guesses: Vec<(usize, u8, &'static str)> = list
        .iter()
        .enumerate()
        .filter_map(|(i, e)| role_of(e).map(|(r, s)| (i, s, r)))
        .collect();
    guesses.sort_by_key(|g| g.1); // stable
    let mut out = vec![String::new(); list.len()];
    let mut taken = std::collections::HashSet::new();
    for (i, _, r) in guesses {
        if taken.insert(r)
            && let Some(slot) = out.get_mut(i)
        {
            *slot = r.to_owned();
        }
    }
    out
}

/// Guesses the JMAP role of one folder: SPECIAL-USE first, then the name.
pub(super) fn role_of(e: &ListEntry) -> Option<(&'static str, u8)> {
    if e.name.eq_ignore_ascii_case("INBOX") {
        return Some(("inbox", ROLE_BY_ATTR));
    }
    if let Some(r) = e.attrs.iter().find_map(|a| special_use(a)) {
        return Some((r, ROLE_BY_ATTR));
    }
    let (mut name, mut strength) = (e.name.as_str(), ROLE_BY_TOP_NAME);
    if !e.delimiter.is_empty()
        && let Some(i) = name.rfind(&e.delimiter)
    {
        name = &name[i + e.delimiter.len()..];
        strength = ROLE_BY_NESTED_NAME;
    }
    role_name(&name.to_lowercase()).map(|r| (r, strength))
}

/// Puts the usual folders first, as clients expect.
pub(super) fn sort_order(role: &str) -> i64 {
    match role {
        "inbox" => 1,
        "drafts" => 2,
        "sent" => 3,
        "archive" => 4,
        "junk" => 5,
        "trash" => 6,
        _ => 10,
    }
}

/// The name of the folder containing `name`, or "".
pub(super) fn parent_name<'a>(name: &'a str, delim: &str) -> &'a str {
    if delim.is_empty() {
        return "";
    }
    match name.rfind(delim) {
        Some(i) if i > 0 => &name[..i],
        _ => "",
    }
}

pub(super) fn no_select(e: &ListEntry) -> bool {
    e.has_attr("\\Noselect") || e.has_attr("\\NonExistent")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, attrs: &[&str]) -> ListEntry {
        ListEntry {
            name: name.into(),
            delimiter: "/".into(),
            attrs: attrs.iter().map(|a| (*a).to_owned()).collect(),
            status: None,
        }
    }

    /// Exchange Online (work and Outlook.com) folder lists, with and without the
    /// SPECIAL-USE attributes, in English and Chinese mailbox languages.
    #[test]
    fn test_roles_exchange() {
        let cases: &[(&str, &[&str], &str)] = &[
            ("INBOX", &[], "inbox"),
            ("Sent Items", &["\\HasNoChildren", "\\Sent"], "sent"),
            ("Sent Items", &["\\HasNoChildren"], "sent"),
            ("Deleted Items", &["\\HasChildren"], "trash"),
            ("Junk Email", &["\\HasNoChildren"], "junk"),
            ("Drafts", &[], "drafts"),
            ("Archive", &[], "archive"),
            ("Deleted", &[], "trash"), // Outlook.com
            ("Junk", &[], "junk"),     // Outlook.com
            ("Sent", &[], "sent"),     // Outlook.com
            ("已发送邮件", &[], "sent"),
            ("已删除邮件", &[], "trash"),
            ("垃圾邮件", &[], "junk"),
            ("草稿", &[], "drafts"),
            ("存档", &[], "archive"),
            ("Outbox", &[], ""),
            ("Conversation History", &[], ""),
            ("Inbox/Receipts", &[], ""),
        ];
        for (name, attrs, want) in cases {
            let got = role_of(&entry(name, attrs)).map_or("", |r| r.0);
            assert_eq!(got, *want, "{name:?} {attrs:?}");
        }
    }

    /// One folder per role: attributes beat names, top-level names beat nested ones.
    #[test]
    fn test_assign_roles_unique() {
        let list = [
            entry("INBOX", &[]),
            entry("Inbox/Archive", &[]),
            entry("Archive", &[]),
            entry("Sent", &[]),
            entry("Sent Items", &["\\Sent"]),
            entry("Projects/Junk", &[]),
            entry("Junk Email", &[]),
            entry("Trash", &[]),
            entry("Deleted Items", &[]),
        ];
        let want = ["inbox", "", "archive", "", "sent", "", "junk", "trash", ""];
        let refs: Vec<&ListEntry> = list.iter().collect();
        assert_eq!(assign_roles(&refs), want);
    }
}

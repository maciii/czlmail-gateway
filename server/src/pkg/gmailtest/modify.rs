use super::fetch::parse_u64;
use super::parse::{NumSet, Parser, TokKind, token_strings};
use super::session::{CmdError, Res, Session, Target, bad, label_list, no};
use super::store::{
    ALL_MAIL, FLAG_DELETED, FLAG_DRAFT, FLAG_FLAGGED, LABEL_SPAM, LABEL_TRASH, Msg, SPAM, TRASH,
    canonical_flag, canonical_label, folder_add, set_flag, set_label,
};

impl Session {
    pub(super) fn store(&mut self, p: &mut Parser<'_>, uid: bool) -> Res {
        if self.read_only {
            return Err(no("[READ-ONLY] folder is read-only"));
        }
        let set = p.str()?;
        let mut t = p.next()?;
        let mut unchanged_since = None;
        if t.kind == TokKind::List {
            let (Some(key), Some(val), 2) = (t.list.first(), t.list.get(1), t.list.len()) else {
                return Err(bad("bad STORE modifiers"));
            };
            if !key.is_atom("UNCHANGEDSINCE") {
                return Err(bad("bad STORE modifiers"));
            }
            unchanged_since =
                Some(parse_u64(&val.text()).ok_or_else(|| bad("bad UNCHANGEDSINCE"))?);
            self.condstore = true;
            t = p.next()?;
        }
        let mut item = t.text().to_ascii_uppercase();
        let mut op = b'=';
        if let Some(&c @ (b'+' | b'-')) = item.as_bytes().first() {
            op = c;
            item.remove(0);
        }
        let silent = item.ends_with(".SILENT");
        if let Some(i) = item.strip_suffix(".SILENT") {
            item = i.to_owned();
        }
        if item != "FLAGS" && item != "X-GM-LABELS" {
            return Err(bad(format!("unsupported STORE item {}", t.text())));
        }
        let values = token_strings(&p.all()?);

        let s = self.s.clone();
        let mut st = s.lock();
        if uid {
            self.push_updates_locked(&st);
        }
        let targets = self.targets_locked(&st, &set, uid)?;
        let mut modified = Vec::new();
        let mut changed: Vec<Target> = Vec::new();
        for tg in targets {
            let Some(m) = st.msgs.get_mut(&tg.id) else {
                continue;
            };
            if unchanged_since.is_some_and(|u| m.mod_seq > u) {
                modified.push(if uid {
                    tg.uid.to_string()
                } else {
                    tg.seq.to_string()
                });
                continue;
            }
            if item == "FLAGS" {
                apply_flags(m, op, &values);
            } else {
                if op == b'=' {
                    m.labels.clear();
                    m.flags.remove(FLAG_FLAGGED);
                    m.flags.remove(FLAG_DRAFT);
                }
                for l in &values {
                    set_label(m, l, op != b'-');
                }
                if op != b'-' {
                    for l in &values {
                        st.ensure_label_folder(&canonical_label(l));
                    }
                }
            }
            st.touch(tg.id);
            changed.push(tg);
        }
        st.sync();
        if !silent || self.condstore {
            let mut lines = Vec::new();
            if let Some(f) = self.sel_folder(&st) {
                for tg in &changed {
                    let Some(m) = st.msgs.get(&tg.id) else {
                        continue;
                    };
                    let mut items = if item == "X-GM-LABELS" {
                        format!("X-GM-LABELS ({})", label_list(m))
                    } else {
                        format!("FLAGS ({})", self.flags_of(f, m).join(" "))
                    };
                    if uid {
                        items = format!("UID {} {items}", tg.uid);
                    }
                    if self.condstore {
                        items.push_str(&format!(" MODSEQ ({})", m.mod_seq));
                    }
                    lines.push(format!("* {} FETCH ({items})", tg.seq));
                }
            }
            for l in lines {
                self.out(l);
            }
        }
        self.seen_mod = st.modseq;
        if !modified.is_empty() {
            let tag = self.tag.clone();
            self.out(format!(
                "{tag} OK [MODIFIED {}] Conditional STORE failed",
                modified.join(",")
            ));
            return Err(CmdError::Answered);
        }
        Ok(())
    }

    pub(super) fn copy_move(&mut self, p: &mut Parser<'_>, uid: bool, mv: bool) -> Res {
        let (Ok(set), Ok(dest)) = (p.str(), p.str()) else {
            return Err(bad("COPY/MOVE needs a set and a folder"));
        };
        if mv && self.read_only {
            return Err(no("[READ-ONLY] folder is read-only"));
        }
        let s = self.s.clone();
        let mut st = s.lock();
        if uid {
            self.push_updates_locked(&st);
        }
        let Some(di) = st
            .folder_index(&dest)
            .filter(|&i| st.folders.get(i).is_some_and(|f| f.selectable()))
        else {
            return Err(no("[TRYCREATE] Folder doesn't exist. (Failure)"));
        };
        let targets = self.targets_locked(&st, &set, uid)?;
        if targets.is_empty() {
            return Ok(());
        }
        let Some(df) = st.folders.get(di) else {
            return Ok(());
        };
        let (dkind, dkey) = (df.kind.clone(), df.key);
        for tg in &targets {
            if let Some(m) = st.msgs.get_mut(&tg.id) {
                folder_add(&dkind, m);
            }
            st.touch(tg.id);
        }
        st.sync();
        let mut src = Vec::new();
        let mut dst = Vec::new();
        let mut uidv = 0;
        if let Some(df) = st.folders.get(di) {
            uidv = df.uidv;
            for tg in &targets {
                if let Some(&du) = df.uid_of.get(&tg.id) {
                    src.push(tg.uid.to_string());
                    dst.push(du.to_string());
                }
            }
        }
        let copy_uid = format!("[COPYUID {uidv} {} {}]", src.join(","), dst.join(","));
        if !mv {
            let tag = self.tag.clone();
            self.out(format!("{tag} OK {copy_uid} (Success)"));
            return Err(CmdError::Answered);
        }
        // All Mail is every message: moving out of it only adds the
        // destination label. Moving out of Trash or Spam restores the message
        // (Gmail's "Move to"), it does not delete it the way EXPUNGE there does.
        if let Some(sel) = self.sel_folder(&st)
            && sel.name != ALL_MAIL
            && sel.key != dkey
        {
            let (sname, skind) = (sel.name.clone(), sel.kind.clone());
            for tg in &targets {
                match sname.as_str() {
                    TRASH => {
                        if let Some(m) = st.msgs.get_mut(&tg.id) {
                            m.labels.remove(LABEL_TRASH);
                        }
                    }
                    SPAM => {
                        if let Some(m) = st.msgs.get_mut(&tg.id) {
                            m.labels.remove(LABEL_SPAM);
                        }
                    }
                    _ => st.folder_remove(&skind, tg.id),
                }
                st.touch(tg.id);
            }
            st.sync();
        }
        self.out(format!("* OK {copy_uid}"));
        self.push_updates_locked(&st);
        Ok(())
    }

    /// Removes \Deleted messages (limited to uids when given) from the
    /// selected folder, with Gmail's meaning: drop the label, or trash /
    /// delete for the system folders.
    pub(super) fn expunge(&mut self, uids: Option<NumSet>) {
        if self.read_only {
            return;
        }
        let s = self.s.clone();
        let mut st = s.lock();
        let Some(f) = self.sel_folder(&st) else {
            return;
        };
        let max_uid = f.max_uid();
        let kind = f.kind.clone();
        let members: Vec<(u32, u64)> = f
            .uids
            .iter()
            .filter_map(|u| f.by_uid.get(u).map(|&id| (*u, id)))
            .collect();
        for (u, id) in members {
            let Some(m) = st.msgs.get_mut(&id) else {
                continue;
            };
            if !m.has_flag(FLAG_DELETED) || uids.as_ref().is_some_and(|ns| !ns.contains(u, max_uid))
            {
                continue;
            }
            m.flags.remove(FLAG_DELETED);
            st.folder_remove(&kind, id);
            st.touch(id);
        }
        st.sync();
        self.push_updates_locked(&st);
    }
}

fn apply_flags(m: &mut Msg, op: u8, flags: &[String]) {
    if op == b'=' {
        m.flags.clear();
    }
    for f in flags {
        if f.eq_ignore_ascii_case(r"\Recent") {
            continue;
        }
        set_flag(m, &canonical_flag(f), op != b'-');
    }
}

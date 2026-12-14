package main

import (
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

// Extra folders for the same index that is handed between Rust and Go.
// Distinguish system labels from user labels and NOSELECT parents. The only
// unread member of the "bin" thread is in Junk; it must not count in Work.
func seedFolders(tx *mailindex.Tx) error {
	var inbox model.IndexMailbox
	if err := tx.DB().First(&inbox, "id = ?", "m1").Error; err != nil {
		return err
	}
	inbox.Role = "inbox"
	inbox.Delimiter = "/"
	inbox.Subscribed = true
	inbox.SortOrder = -1
	if err := tx.UpdateMailbox(&inbox, true); err != nil {
		return err
	}
	for _, b := range []model.IndexMailbox{
		{ID: "parent", Name: "Projects", NoSelect: true, Delimiter: "/", SortOrder: 2},
		{ID: "work", Name: "Projects/Work", ParentID: "parent", Delimiter: "/", Virtual: true, Label: "Work", SortOrder: 2},
		{ID: "system", Name: "Important", Virtual: true, Label: "\\Important", NoSelect: true, Delimiter: "/"},
		{ID: "bin", Name: "Junk", Role: "junk"},
		{ID: "trash", Name: "Trash", Role: "trash"},
	} {
		if err := tx.CreateMailbox(&b); err != nil {
			return err
		}
	}
	for i, id := range []string{"work", "trash", "bin"} {
		e := model.IndexEmail{ID: "extra-" + id, ThreadID: "bin-thread", Size: 51}
		if id != "bin" {
			e.Seen = true
			e.Keywords = mailindex.Keywords{"$seen": true}.JSON()
		}
		if err := tx.CreateEmail(&e, nil, id, uint32(i+1), 13); err != nil {
			return err
		}
	}
	return nil
}

func folderCases(record func(...any), old map[string]string, many []string) {
	get := func(ids []string, props []string, tag string) any {
		return []any{"Mailbox/get", map[string]any{"accountId": account, "ids": ids, "properties": props}, tag}
	}
	record([]any{"Mailbox/get", map[string]any{"accountId": account}, "all"},
		get([]string{"#inbox", "m1", "m1", "hidden", "missing", "hidden", "#noid", "#another"}, []string{"role", "isSubscribed", "name"}, "aliases"),
		get([]string{}, nil, "empty"), get([]string{"work", "archive"}, []string{}, "id-only"))
	ref := func(path string) any {
		return map[string]string{"resultOf": "a", "name": "Mailbox/changes", "path": path}
	}
	record([]any{"Mailbox/changes", map[string]any{"accountId": account, "sinceState": old[mailindex.TypeMailbox]}, "a"},
		[]any{"Mailbox/get", map[string]any{"accountId": account, "#ids": ref("/updated"), "#properties": ref("/updatedProperties")}, "b"},
		[]any{"Core/echo", map[string]any{"#counts": map[string]string{"resultOf": "b", "name": "Mailbox/get", "path": "/list/*/unreadThreads"}}, "c"})
	badIDs := make([]any, len(many))
	for i, id := range many {
		badIDs[i] = id
	}
	badIDs[len(badIDs)-1] = false
	record(get(many[:500], nil, "limit"), get(many, nil, "over"), get(nil, []string{"unknown"}, "unknown"),
		[]any{"Mailbox/get", map[string]any{"accountId": "other"}, "absent"},
		[]any{"Mailbox/get", map[string]any{"accountId": 42}, "account-shape"},
		[]any{"Mailbox/get", map[string]any{"accountId": account, "ids": 7}, "ids-shape"},
		[]any{"Mailbox/get", map[string]any{"accountId": account, "properties": []any{true}}, "property-shape"},
		[]any{"Mailbox/get", map[string]any{"accountId": account, "ids": badIDs}, "over-bad-id"},
		[]any{"Mailbox/get", map[string]any{"accountId": account, "ids": many, "properties": []any{true}}, "over-bad-property"},
		get(many, []string{"unknown"}, "over-unknown-property"))
}

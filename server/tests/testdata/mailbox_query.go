package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"

	"github.com/woodchen-ink/czlmail-gateway/database"
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

func syntheticQueries(root string) {
	idx, err := mailindex.Open(root, account)
	check(err)
	_, err = idx.Write(func(tx *mailindex.Tx) error {
		if err := seedFolders(tx); err != nil {
			return err
		}
		for _, box := range []model.IndexMailbox{
			{ID: "unicode-root", Name: "ΑΘΉΝΑ", Delimiter: "/", Subscribed: true, SortOrder: 8},
			{ID: "unicode-child", Name: "ΑΘΉΝΑ/Alpha", ParentID: "unicode-root", Delimiter: "/", Subscribed: true, SortOrder: 1},
			{ID: "grandchild", Name: "ΑΘΉΝΑ/Alpha/Work", ParentID: "unicode-child", Delimiter: "/", Subscribed: false, SortOrder: -2},
			{ID: "ghost-parent-child", Name: "Old/Archived", ParentID: "hidden", Delimiter: "/", Subscribed: true, SortOrder: 1},
		} {
			if err := tx.CreateMailbox(&box); err != nil {
				return err
			}
		}
		return nil
	})
	check(err)
	check(idx.Close())

	values := queryWire(root)
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"root": root, "wire": values}))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "reopen\n" {
		return
	}
	mainDB(root, false)
	again := queryWire(root)
	if !reflect.DeepEqual(values, again) {
		panic("Go mailbox query changed on reopen")
	}
	fmt.Println("rollback-ok")
}

func queryWire(root string) []any {
	return mailWire(root, nil, func(record func(...any)) {
		call := func(tag string, args map[string]any) any {
			if _, ok := args["accountId"]; !ok {
				args["accountId"] = account
			}
			return []any{"Mailbox/query", args, tag}
		}
		sort := []any{map[string]any{"property": "sortOrder", "isAscending": false}, map[string]any{"property": "name", "collation": "i;unicode-casemap"}}
		record(call("all", map[string]any{"calculateTotal": true}),
			call("tree", map[string]any{"sort": sort, "sortAsTree": true, "calculateTotal": true}),
			call("anchor", map[string]any{"sort": sort, "sortAsTree": true, "anchor": "unicode-root", "anchorOffset": -1, "limit": 4}),
			call("past", map[string]any{"position": 500, "calculateTotal": true}),
			call("last", map[string]any{"position": -2, "limit": 1}),
			call("empty-page", map[string]any{"limit": 0, "calculateTotal": true}),
			call("clamp", map[string]any{"anchor": "m1", "anchorOffset": -1000, "limit": 1}))
		filter := map[string]any{"operator": "OR", "conditions": []any{
			map[string]any{"operator": "AND", "conditions": []any{map[string]any{"isSubscribed": true}, map[string]any{"name": "ΑΘΉΝΑ"}}},
			map[string]any{"parentId": "unicode-root", "hasAnyRole": false},
		}}
		record(call("nested", map[string]any{"filter": filter, "sortAsTree": true, "filterAsTree": true}),
			call("null-fields", map[string]any{"filter": map[string]any{"parentId": nil, "role": nil}, "calculateTotal": true}),
			call("orphan", map[string]any{"filter": map[string]any{"parentId": "hidden"}, "sortAsTree": true, "filterAsTree": true}),
			call("not", map[string]any{"filter": map[string]any{"operator": "NOT", "conditions": []any{map[string]any{"role": "inbox"}, map[string]any{"role": "trash"}}}}),
			call("filter-by-parent", map[string]any{"filter": map[string]any{"name": "Work"}, "filterAsTree": true, "calculateTotal": true}),
			call("empty-or", map[string]any{"filter": map[string]any{"operator": "OR", "conditions": []any{}}, "calculateTotal": true}))
		record(call("bad-sort", map[string]any{"sort": []any{map[string]any{"property": "role"}}}),
			call("bad-filter", map[string]any{"filter": map[string]any{"parentId": 7}}),
			call("bad-operator", map[string]any{"filter": map[string]any{"operator": "X"}}),
			call("bad-account-first", map[string]any{"accountId": "other", "sort": []any{map[string]any{"property": "role"}}}),
			call("missing-anchor", map[string]any{"anchor": "absent"}),
			call("negative-first", map[string]any{"anchor": "absent", "limit": -1}),
			call("bad-limit", map[string]any{"limit": "1"}),
			call("bad-bool", map[string]any{"sortAsTree": "true"}),
			call("bad-position", map[string]any{"position": 1.5}))
		record(call("q", map[string]any{"sort": sort, "filter": map[string]any{"hasAnyRole": true}, "calculateTotal": true}),
			[]any{"Mailbox/get", map[string]any{"accountId": account, "#ids": map[string]string{"resultOf": "q", "name": "Mailbox/query", "path": "/ids"}, "properties": []string{"name", "role"}}, "get"},
			[]any{"Mailbox/queryChanges", map[string]any{"accountId": account, "sinceQueryState": "sample"}, "changes"},
			[]any{"Mailbox/queryChanges", map[string]any{"accountId": "other"}, "absent"})

	})
}

func mailWire(root string, created map[string]string, produce func(func(...any))) []any {
	db, err := database.Open(root)
	check(err)
	idx, err := mailindex.Open(root, account)
	check(err)
	const base = "https://local.invalid/base"
	// Auth supplies a synthetic fixed principal; the original App account
	// source queries its real Go user/upstream DB and the real Mail handlers.
	f := fixture{idx: idx}
	accounts := service.NewUpstreamAccounts(db, &service.UpstreamManager{}, base+"/admin/")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := jmapserver.New(jmapserver.Options{BaseURL: base, DataDir: root, Auth: f, Accounts: accounts, Log: log})
	check(err)
	srv.RegisterCapability(mail.Capability, struct{}{})
	cache, err := mail.NewCache(filepath.Join(root, "cache"), 0)
	check(err)
	svc, err := mail.New(mail.Options{Upstreams: f, Log: log, Cache: cache, Uploads: srv.Uploads()})
	check(err)
	svc.Register(srv)
	out := make([]any, 0)
	record := func(calls ...any) {
		envelope := map[string]any{"using": []string{service.MailCapability, jmapserver.CoreCapability}, "methodCalls": calls}
		if created != nil {
			envelope["createdIds"] = created
		}
		request, err := json.Marshal(envelope)
		check(err)
		rec := httptest.NewRecorder()
		srv.API(rec, httptest.NewRequest("POST", "/jmap/api", bytes.NewReader(request)))
		var response any
		check(json.Unmarshal(rec.Body.Bytes(), &response))
		if rec.Code != 200 {
			panic("unexpected request-level failure")
		}
		out = append(out, map[string]any{"input": string(request), "response": response, "headers": rec.Header()})
	}
	produce(record)
	srv.Close()
	check(idx.Close())
	check(database.Close(db))
	return out
}

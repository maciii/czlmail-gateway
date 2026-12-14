package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"time"

	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

func syntheticThreads(root string, emailQueries bool) {
	idx, err := mailindex.Open(root, account)
	check(err)
	prior, err := idx.State(mailindex.TypeThread)
	check(err)
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	_, err = idx.Write(func(tx *mailindex.Tx) error {
		rows := []model.IndexEmail{
			{ID: "loose", ThreadID: "thread-orphan", ReceivedAt: base},
			{ID: "c-final", ThreadID: "t1", ReceivedAt: base.Add(time.Hour)},
			{ID: "b-equal", ThreadID: "t1", ReceivedAt: base},
			{ID: "a-equal", ThreadID: "t1", ReceivedAt: base},
			{ID: "d-other", ThreadID: "thread-other", ReceivedAt: base},
			{ID: "e-moved", ThreadID: "t1", ReceivedAt: base.Add(-time.Hour)},
		}
		for i, row := range rows {
			row.Size = int64(10 + i)
			row.Subject = "Budget_100%"
			row.From = `[{"name":"Sender","email":"sender@example.invalid"}]`
			row.To = `[{"name":"Recipient","email":"recipient@example.invalid"}]`
			row.HasAttachment = i%2 == 0
			if i == 2 {
				row.Seen = true
				row.Keywords = `{"$seen":true,"project":true}`
			}
			if i == 4 {
				row.Subject = "Different"
				row.From = `[{"name":"Other","email":"other@example.invalid"}]`
			}
			if err := tx.CreateEmail(&row, nil, "m1", uint32(100+i), 1); err != nil {
				return err
			}
		}
		return tx.Detach("m1", []uint32{100, 105})
	})
	check(err)
	check(idx.Close())
	run := func() []any {
		if emailQueries {
			return emailQueryWire(root)
		}
		return threadWire(root, prior)
	}
	wire := run()
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"root": root, "wire": wire}))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "reopen\n" {
		return
	}
	mainDB(root, false)
	if !reflect.DeepEqual(wire, run()) {
		panic("Go thread query changed on reopen")
	}
	fmt.Println("rollback-ok")
}

func threadWire(root, prior string) []any {
	return mailWire(root, map[string]string{"knownThread": "t1"}, func(record func(...any)) {
		get := func(id string, args map[string]any) any {
			if _, ok := args["accountId"]; !ok {
				args["accountId"] = account
			}
			return []any{"Thread/get", args, id}
		}
		resolved := map[string]string{"resultOf": "grouped", "name": "Thread/get", "path": "/list/0/emailIds"}
		record(get("grouped", map[string]any{"ids": []any{"t1", "thread-orphan", "thread-other", "t1", nil, "#knownThread"}}),
			[]any{"Email/get", map[string]any{"accountId": account, "#ids": resolved, "properties": []string{"id", "threadId", "size"}}, "messages"},
			get("id-only", map[string]any{"ids": []string{"t1"}, "properties": []string{"id"}}),
			get("empty", map[string]any{"ids": []string{}}))
		many := make([]string, 501)
		for i := range many {
			many[i] = fmt.Sprintf("missing-%d", i)
		}
		many[0] = "t1"
		record(get("exact-limit", map[string]any{"ids": many[:500], "properties": []string{}}),
			get("too-many", map[string]any{"ids": many, "properties": []string{"unknown"}}),
			get("no-list", map[string]any{}),
			get("null-list", map[string]any{"ids": nil, "accountId": "other"}),
			get("bad-property", map[string]any{"ids": []string{}, "properties": []string{"bad"}}),
			get("bad-id-type", map[string]any{"ids": []any{true}}),
			get("wrong-property-type", map[string]any{"ids": many, "properties": []any{true}}),
			get("wrong-owner", map[string]any{"ids": []string{"t1"}, "accountId": "other"}))
		record([]any{"Thread/changes", map[string]any{"accountId": account, "sinceState": prior}, "changes"},
			get("get-created", map[string]any{"#ids": map[string]string{"resultOf": "changes", "name": "Thread/changes", "path": "/created"}}),
			get("get-updated", map[string]any{"#ids": map[string]string{"resultOf": "changes", "name": "Thread/changes", "path": "/updated"}}))
	})
}

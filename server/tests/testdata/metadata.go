package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

// Only local index properties. No defaults, body, header or provider reads.
func metadataCases(srv *jmapserver.Server, old map[string]string) []any {
	var out []any
	props := []string{"threadId", "mailboxIds", "keywords", "blobId", "size", "hasAttachment", "messageId"}
	record := func(calls ...any) {
		body, err := json.Marshal(map[string]any{"using": []string{jmapserver.CoreCapability, mail.Capability}, "createdIds": map[string]string{"alias": "e1", "inbox": "m1"}, "methodCalls": calls})
		check(err)
		rec := httptest.NewRecorder()
		srv.API(rec, httptest.NewRequest("POST", "/jmap/api", bytes.NewReader(body)))
		var result any
		check(json.Unmarshal(rec.Body.Bytes(), &result))
		if rec.Code != 200 {
			panic("unexpected metadata status")
		}
		out = append(out, map[string]any{"input": string(body), "result": result, "headers": rec.Header()})
	}
	get := func(ids []string, properties []string, tag string) any {
		return []any{"Email/get", map[string]any{"accountId": account, "ids": ids, "properties": properties}, tag}
	}
	record(get([]string{"#alias", "e1", "sibling", "orphan", "unknown", "unknown", "#noid", "#another"}, props, "all"),
		get(nil, props, "newest"), get([]string{}, props, "none"), get([]string{"e1"}, []string{}, "only-id"))
	record([]any{"Email/changes", map[string]any{"accountId": account, "sinceState": old[mailindex.TypeEmail]}, "a"},
		[]any{"Email/get", map[string]any{"accountId": account, "#ids": map[string]string{"resultOf": "a", "name": "Email/changes", "path": "/updated"}, "properties": props}, "b"},
		[]any{"Core/echo", map[string]any{"#ids": map[string]string{"resultOf": "b", "name": "Email/get", "path": "/list/*/id"}}, "c"})
	many := strings.Split(strings.Repeat("e1,", 500), ",")
	distinct := make([]string, 500)
	for i := range distinct {
		distinct[i] = "missing-" + strconv.Itoa(i)
	}
	distinct[499] = "e1"
	record(get(distinct, props, "distinct"))
	record(get(many[:500], props, "limit"), get(many, props, "over"), get([]string{"e1"}, []string{"unknown"}, "prop"),
		[]any{"Email/get", map[string]any{"accountId": "other", "properties": props}, "no"},
		[]any{"Email/get", map[string]any{"accountId": account, "properties": props, "maxBodyValueBytes": -1}, "negative"})
	folderCases(record, old, many)
	return out
}

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/woodchen-ink/czlmail-gateway/database"
	"github.com/woodchen-ink/czlmail-gateway/handler"
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/router"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

const fixturePlain = "A\u00e9\u4e2dZ"

type bootProvider struct{ fixture }

func (p bootProvider) FetchSection(_ context.Context, email, section string, w io.Writer) error {
	if (email != "boot-email" || section != "1") && (email != "boot-mixed" || section != "1.1") {
		panic("unexpected synthetic section")
	}
	_, err := io.WriteString(w, fixturePlain)
	return err
}
func (p bootProvider) Lookup(id string) (*service.Handle, *jmapserver.UpstreamError) {
	if id != account {
		panic("unexpected account")
	}
	return &service.Handle{Upstream: p}, nil
}

func bootInbox(root string) {
	db, err := database.Open(root)
	check(err)
	check(db.Model(&model.Upstream{}).Where("public_id = ?", account).Update("is_default", true).Error)
	check(database.Close(db))
	idx, err := mailindex.Open(root, account)
	check(err)
	_, err = idx.Write(func(tx *mailindex.Tx) error {
		if err := seedFolders(tx); err != nil {
			return err
		}
		e := model.IndexEmail{ID: "boot-email", ThreadID: "boot-thread", Size: 77, BodyStructure: fmt.Sprintf("{\"path\":\"1\",\"type\":\"text\",\"subtype\":\"plain\",\"params\":{\"charset\":\"UTF-8\"},\"encoding\":\"8bit\",\"size\":%d}", len(fixturePlain)), ReceivedAt: time.Date(2026, 12, 14, 10, 20, 30, 0, time.UTC)}
		if err := tx.CreateEmail(&e, nil, "m1", 144, 1); err != nil {
			return err
		}
		index := fmt.Sprintf("{\"path\":\"\",\"type\":\"multipart\",\"subtype\":\"mixed\",\"parts\":[{\"path\":\"1\",\"type\":\"multipart\",\"subtype\":\"alternative\",\"parts\":[{\"path\":\"1.1\",\"type\":\"text\",\"subtype\":\"plain\",\"params\":{\"charset\":\"utf-8\"},\"encoding\":\"8bit\",\"size\":%d},{\"path\":\"1.2\",\"type\":\"text\",\"subtype\":\"html\",\"params\":{\"charset\":\"utf-8\"},\"encoding\":\"8bit\",\"size\":44}]},{\"path\":\"2\",\"type\":\"application\",\"subtype\":\"pdf\",\"encoding\":\"base64\",\"size\":80,\"disposition\":\"attachment\",\"id\":\" <fixture-part@example.invalid> \",\"dispParams\":{\"filename\":\"fixture.pdf\"}}]}", len(fixturePlain))
		mixed := model.IndexEmail{ID: "boot-mixed", ThreadID: "boot-mixed-thread", Size: 168, HasAttachment: true, BodyStructure: index,
			ReceivedAt: time.Date(2025, 12, 14, 10, 20, 30, 0, time.UTC)}
		return tx.CreateEmail(&mixed, nil, "m1", 146, 1)
	})
	check(err)
	check(idx.Close())
	wire := bootWire(root, nil)
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"root": root, "wire": wire}))
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil || line != "advance\n" {
		return
	}
	cursors := map[string]string{"Email": bootState(wire, 1), "Thread": bootState(wire, 2)}
	idx, err = mailindex.Open(root, account)
	check(err)
	_, err = idx.Write(func(tx *mailindex.Tx) error {
		if err := tx.SetKeywords("m1", 144, mailindex.Keywords{"$seen": true}, 2); err != nil {
			return err
		}
		sent := time.Date(2026, 12, 14, 16, 0, 0, 345678, time.FixedZone("fixture", 8*60*60))
		e := model.IndexEmail{ID: "boot-reply", ThreadID: "boot-thread", Size: 64, Subject: "Synthetic reply",
			ReceivedAt: sent.Add(time.Minute), SentAt: &sent, From: mailindex.EncodeJSON([]mailindex.Address{{Name: "Fixture", Email: "sender@example.invalid"}}),
			To: mailindex.EncodeJSON([]mailindex.Address{{Email: "reader@example.invalid"}}), InReplyTo: "[\"boot-parent@example.invalid\"]",
			MessageID: "boot-reply@example.invalid", Preview: "Fixture excerpt"}
		return tx.CreateEmail(&e, nil, "m1", 145, 2)
	})
	check(err)
	check(idx.Close())
	after := bootWire(root, cursors)
	check(json.NewEncoder(os.Stdout).Encode(after))
	line, err = reader.ReadString('\n')
	if err != nil || line != "reopen\n" {
		return
	}
	mainDB(root, false)
	if !reflect.DeepEqual(after, bootWire(root, cursors)) {
		panic("Go inbox flow changed after reopen")
	}
	fmt.Println("rollback-ok")
}

func bootState(wire []any, n int) string {
	row := wire[5].(map[string]any)["body"].(map[string]any)["methodResponses"].([]any)[n].([]any)
	return row[1].(map[string]any)["state"].(string)
}

func bootWire(root string, cursors map[string]string) []any {
	db, err := database.Open(root)
	check(err)
	idx, err := mailindex.Open(root, account)
	check(err)
	const base = "https://local.invalid/base"
	const version = "fixture-boot-v1"
	f := bootProvider{fixture{idx: idx}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := jmapserver.New(jmapserver.Options{BaseURL: base, DataDir: root, Auth: f, Accounts: service.NewUpstreamAccounts(db, &service.UpstreamManager{}, base+"/admin/"), Log: log})
	check(err)
	info := jmapserver.GatewayInfo{Version: version, ProtocolVersion: 1, AdminURL: base + "/admin/"}
	srv.RegisterCapability(jmapserver.GatewayCapability, info)
	srv.RegisterCapability(mail.Capability, struct{}{})
	cache, err := mail.NewCache(filepath.Join(root, "cache"), 0)
	check(err)
	svc, err := mail.New(mail.Options{Upstreams: f, Log: log, Cache: cache, Uploads: srv.Uploads()})
	check(err)
	svc.Register(srv)
	h := router.New(router.Deps{Log: log, ClientIP: func(*http.Request) string { return "192.0.2.1" }, Health: &handler.Health{DB: db, Version: version, Log: log}, JMAP: srv, Czlmail: &handler.CzlmailConfig{Gateway: info}})
	reqs := [][3]string{{"GET", "/healthz", ""}, {"GET", "/.well-known/czlmail.json", ""}, {"GET", "/.well-known/jmap", ""}, {"GET", "/jmap/session", ""}}
	ref := func(id, name, path string) map[string]string {
		return map[string]string{"resultOf": id, "name": name, "path": path}
	}
	calls := []any{[]any{"Mailbox/query", map[string]any{"accountId": account, "filter": map[string]string{"role": "inbox"}}, "inbox"}}
	appendPost := func(calls []any) {
		raw, err := json.Marshal(map[string]any{"using": []string{jmapserver.CoreCapability, mail.Capability, jmapserver.GatewayCapability}, "methodCalls": calls})
		check(err)
		reqs = append(reqs, [3]string{"POST", "/jmap/api", string(raw)})
	}
	appendPost(calls)
	appendPost([]any{
		[]any{"Email/query", map[string]any{"accountId": account, "filter": map[string]string{"inMailbox": "m1"}, "limit": 1}, "emails"},
		[]any{"Email/get", map[string]any{"accountId": account, "#ids": ref("emails", "Email/query", "/ids"), "properties": []string{"id", "threadId", "size"}}, "metadata"},
		[]any{"Thread/get", map[string]any{"accountId": account, "#ids": ref("metadata", "Email/get", "/list/*/threadId")}, "threads"},
		[]any{"Email/get", map[string]any{"accountId": account, "#ids": ref("threads", "Thread/get", "/list/0/emailIds"), "properties": []string{"id", "size"}}, "members"},
	})
	bodyGet := func(cap int, fetch bool, id string) any {
		return []any{"Email/get", map[string]any{
			"accountId": account, "ids": []string{"boot-email"}, "properties": []string{"id", "textBody", "bodyStructure", "attachments", "bodyValues"},
			"bodyProperties": []string{"partId", "blobId", "type", "charset", "size", "name", "subParts"}, "fetchTextBodyValues": fetch, "maxBodyValueBytes": cap}, id}
	}
	appendPost([]any{bodyGet(4, true, "truncated"), bodyGet(0, true, "whole"), bodyGet(0, false, "not-fetched")})
	mixedGet := func(fetch bool, id string) any {
		props := []string{"id", "hasAttachment", "textBody", "htmlBody", "attachments", "bodyStructure"}
		if fetch {
			props = append(props, "bodyValues")
		}
		return []any{"Email/get", map[string]any{"accountId": account, "ids": []string{"boot-mixed"}, "properties": props,
			"bodyProperties":      []string{"name", "type", "partId", "blobId", "size", "cid", "disposition", "charset"},
			"fetchTextBodyValues": fetch, "maxBodyValueBytes": 4}, id}
	}
	appendPost([]any{mixedGet(false, "mixed-metadata"), mixedGet(true, "mixed-plain")})
	if cursors != nil {
		delta := func(typ string) any {
			return []any{typ + "/changes", map[string]any{"accountId": account, "sinceState": cursors[typ]}, typ}
		}
		appendPost([]any{
			delta("Email"), delta("Thread"),
			[]any{"Thread/get", map[string]any{"accountId": account, "#ids": ref("Thread", "Thread/changes", "/updated")}, "thread-after"},
			[]any{"Email/get", map[string]any{"accountId": account, "#ids": ref("thread-after", "Thread/get", "/list/0/emailIds"),
				"properties": []string{"id", "subject", "sentAt", "receivedAt", "preview", "from", "to", "sender", "inReplyTo", "references", "keywords"}}, "envelopes"},
			[]any{"Email/changes", map[string]any{"accountId": account, "#sinceState": ref("Email", "Email/changes", "/newState")}, "at-current"},
		})
	}
	var out []any
	for _, r := range reqs {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(r[0], r[1], bytes.NewBufferString(r[2])))
		var body any
		if rec.Code == 302 {
			body = rec.Body.String()
		} else {
			check(json.Unmarshal(rec.Body.Bytes(), &body))
		}
		out = append(out, map[string]any{"method": r[0], "path": r[1], "request": r[2], "status": rec.Code, "body": body,
			"content_type": rec.Header().Get("Content-Type"), "cache_control": rec.Header().Get("Cache-Control"), "location": rec.Header().Get("Location")})
	}
	srv.Close()
	check(idx.Close())
	check(database.Close(db))
	return out
}

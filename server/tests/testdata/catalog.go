package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"

	"github.com/woodchen-ink/czlmail-gateway/database"
	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

// Real Go session source and methods, but no provider runner, network or credentials.
func catalogCases(root string) []any {
	db, err := database.Open(root)
	check(err)
	idx, err := mailindex.Open(root, account)
	check(err)
	const base = "https://local.invalid/base"
	manager := &service.UpstreamManager{}
	accounts := service.NewUpstreamAccounts(db, manager, base+"/admin/")
	who := fixture{idx: idx}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := jmapserver.New(jmapserver.Options{BaseURL: base, DataDir: root, Auth: who, Accounts: accounts, Log: log})
	check(err)
	srv.RegisterCapability(mail.Capability, struct{}{})
	cache, err := mail.NewCache(filepath.Join(root, "cache"), 0)
	check(err)
	svc, err := mail.New(mail.Options{Upstreams: who, Log: log, Cache: cache, Uploads: srv.Uploads()})
	check(err)
	svc.Register(srv)
	var out []any
	for _, current := range []struct {
		body    string
		running bool
	}{
		{"", true},
		{`{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Core/echo",{"box":"test_A-1"},"a"],["Mailbox/get",{"#accountId":{"resultOf":"a","name":"Core/echo","path":"/box"},"properties":["name"]},"b"],["Email/get",{"accountId":"test_A-1","ids":["e1","unknown"],"properties":["id","size"]},"c"],["Email/changes",{"accountId":"test_A-1","sinceState":"1700000001-2","maxChanges":1},"d"],["Mailbox/get",{"accountId":"other"},"e"]]}`, true},
		{`{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Mailbox/get",{"accountId":"test_A-1","properties":["name"]},"no-runner"]]}`, false},
	} {
		body := current.body
		if !current.running {
			svc, err = mail.New(mail.Options{Upstreams: manager, Log: log, Cache: cache, Uploads: srv.Uploads()})
			check(err)
			svc.Register(srv)
		}
		rec := httptest.NewRecorder()
		if body == "" {
			srv.Session(rec, httptest.NewRequest("GET", "/jmap/session", nil))
		} else {
			srv.API(rec, httptest.NewRequest("POST", "/jmap/api", strings.NewReader(body)))
		}
		var result any
		check(json.Unmarshal(rec.Body.Bytes(), &result))
		if rec.Code != 200 {
			panic("Go catalog read failed")
		}
		out = append(out, map[string]any{"input": body, "result": result, "headers": rec.Header(), "running": current.running})
	}
	srv.Close()
	check(idx.Close())
	check(database.Close(db))
	return out
}

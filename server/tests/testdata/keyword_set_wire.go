package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"

	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

type keywordWorker struct {
	fixture
	calls int
}

func (w *keywordWorker) Lookup(id string) (*service.Handle, *jmapserver.UpstreamError) {
	if id != account {
		panic("unexpected fixture account")
	}
	return &service.Handle{Upstream: w}, nil
}
func (w *keywordWorker) SetKeywords(_ context.Context, ids, add, remove []string) (map[string]string, error) {
	if len(ids) != 1 || ids[0] != "e1" {
		panic("unexpected fixture keyword worker target")
	}
	w.calls++
	var e model.IndexEmail
	check(w.idx.DB().First(&e, "id = ?", "e1").Error)
	kw := mailindex.ParseKeywords(e.Keywords)
	for _, k := range add {
		kw[k] = true
	}
	for _, k := range remove {
		delete(kw, k)
	}
	touched, err := w.idx.Write(func(tx *mailindex.Tx) error { return tx.SetKeywords("m1", 42, kw, 0) })
	return touched, err
}

func keywordState(idx *mailindex.Store) map[string]any {
	var e model.IndexEmail
	check(idx.DB().First(&e, "id = ?", "e1").Error)
	return map[string]any{"states": idx.States(), "keywords": e.Keywords, "seen": e.Seen, "flagged": e.Flagged}
}

func keywordSetWire(root string) {
	control, err := mailindex.Open(root, account)
	check(err)
	check(control.Close())
	subject := filepath.Join(root, "rust-subject")
	check(os.Mkdir(subject, 0700))
	check(os.Mkdir(filepath.Join(subject, "upstreams"), 0700))
	p := filepath.Join("upstreams", account+".sqlite")
	original, err := os.ReadFile(filepath.Join(root, p))
	check(err)
	check(os.WriteFile(filepath.Join(subject, p), original, 0600))
	catalogue, err := os.ReadFile(filepath.Join(root, "gateway.sqlite"))
	check(err)
	check(os.WriteFile(filepath.Join(subject, "gateway.sqlite"), catalogue, 0600))
	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	control, err = mailindex.Open(root, account)
	check(err)
	check(out.Encode(map[string]any{"root": root, "before": keywordState(control)}))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	worker := &keywordWorker{fixture: fixture{idx: control}}
	srv, err := jmapserver.New(jmapserver.Options{BaseURL: "https://local.invalid", DataDir: root, Auth: worker, Accounts: worker, Log: log})
	check(err)
	srv.RegisterCapability(mail.Capability, struct{}{})
	cache, err := mail.NewCache(filepath.Join(root, "cache"), 0)
	check(err)
	svc, err := mail.New(mail.Options{Upstreams: worker, Log: log, Cache: cache, Uploads: srv.Uploads()})
	check(err)
	svc.Register(srv)
	cases := []struct {
		id    string
		patch map[string]any
		stale bool
	}{
		{"e1", map[string]any{"keywords/$SEEN": true}, false},
		{"e1", map[string]any{"keywords/$seen": true}, false},
		{"e1", map[string]any{"keywords/$seen": nil}, true},
		{"e1", map[string]any{"keywords": map[string]bool{"$Flagged": true, "project": true}}, false},
		{"e1", map[string]any{"keywords/project": false}, false},
		{"e1", map[string]any{"keywords/project": "invalid"}, false},
		{"missing", map[string]any{"keywords/project": true}, false},
		{"e1", map[string]any{"keywords/$flagged": nil}, false},
	}
	for _, c := range cases {
		state, err := control.State(mailindex.TypeEmail)
		check(err)
		if c.stale {
			state += "-stale"
		}
		args := map[string]any{"accountId": account, "ifInState": state, "update": map[string]any{c.id: c.patch}}
		raw, err := json.Marshal(map[string]any{"using": []string{jmapserver.CoreCapability, mail.Capability}, "methodCalls": [][]any{{"Email/set", args, "set"}}})
		check(err)
		rec := httptest.NewRecorder()
		srv.API(rec, httptest.NewRequest("POST", "/jmap/api", bytes.NewReader(raw)))
		var envelope struct{ MethodResponses []json.RawMessage }
		check(json.Unmarshal(rec.Body.Bytes(), &envelope))
		if rec.Code != 200 || len(envelope.MethodResponses) != 1 {
			panic("unexpected Go Email/set response")
		}
		snapshot := keywordState(control)
		check(out.Encode(map[string]any{"input": string(raw), "method": envelope.MethodResponses[0], "state": snapshot, "workerCalls": worker.calls}))
		if !in.Scan() || in.Text() != "committed" {
			return
		}
		idx, err := mailindex.Open(subject, account)
		check(err)
		if !reflect.DeepEqual(keywordState(idx), snapshot) {
			panic("Go reopen differs from Rust fixture state")
		}
		check(idx.Close())
	}
	srv.Close()
	check(control.Close())
	// Resume the old writer on the closed Rust subject.
	idx, err := mailindex.Open(subject, account)
	check(err)
	states, err := idx.Write(func(tx *mailindex.Tx) error { return tx.SetKeywords("m1", 42, mailindex.Keywords{"$seen": true}, 0) })
	check(err)
	if len(states) != 2 {
		panic("old writer did not advance")
	}
	check(out.Encode(keywordState(idx)))
	check(idx.Close())
	check(out.Encode("subject-closed"))
	in.Scan()
}

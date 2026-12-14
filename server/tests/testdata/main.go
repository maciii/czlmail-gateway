// This helper only creates fresh temporary databases. It never accepts a path,
// account, key or provider configuration from the caller.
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
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/pkg/crypto"
	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
	"github.com/woodchen-ink/czlmail-gateway/service/upstream"
)

const account = "test_A-1"

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// Only Index is implemented. No provider method or network adapter is needed.
type fixture struct {
	upstream.Upstream
	idx      *mailindex.Store
	scenario string
}

func (f fixture) Index() *mailindex.Store { return f.idx }
func (f fixture) Lookup(id string) (*service.Handle, *jmapserver.UpstreamError) {
	if id != account {
		panic("unexpected account")
	}
	return &service.Handle{Upstream: f}, nil
}
func (f fixture) Authenticate(*http.Request) (string, error) {
	switch f.scenario {
	case "rejected":
		return "", nil
	case "throttled":
		return "", throttled{}
	}
	return "demo", nil
}

type throttled struct{}

func (throttled) Error() string          { return "fixture" }
func (throttled) RetryAfterSeconds() int { return 13 }

func (f fixture) UserSession(context.Context, string) (*jmapserver.UserSession, error) {
	if f.scenario == "empty" {
		return &jmapserver.UserSession{Username: "demo"}, nil
	}
	return &jmapserver.UserSession{Username: "demo", Accounts: map[string]*jmapserver.Account{
		account: {Name: "example", AccountCapabilities: map[string]any{mail.Capability: struct{}{}}},
	}}, nil
}

func mainDB(root string, seed bool) {
	db, err := database.Open(root)
	check(err)
	ring, err := crypto.NewKeyring(3, bytes.Repeat([]byte{42}, 32))
	check(err)
	aad := crypto.AAD{Table: "upstreams", RowID: account, Column: "password_sealed"}
	if seed {
		sealed, err := ring.Seal(crypto.PurposeUpstreamSecret, aad, []byte("synthetic-only"))
		check(err)
		user := model.User{PublicID: "demo", Name: "demo", Email: "demo@example.invalid", Role: "owner", PasswordHash: "unused"}
		check(db.Create(&user).Error)
		check(db.Create(&model.Upstream{PublicID: account, UserID: user.ID, Kind: "imap", Name: "Fixture", Email: user.Email, PasswordSealed: sealed,
			Status: jmapserver.UpstreamSyncing, StatusSince: time.Date(2026, 3, 2, 1, 2, 3, 123456789, time.FixedZone("fixture", 8*60*60))}).Error)
	}
	var u model.Upstream
	check(db.First(&u, "public_id = ?", account).Error)
	plain, err := ring.Open(crypto.PurposeUpstreamSecret, aad, u.PasswordSealed)
	check(err)
	if string(plain) != "synthetic-only" || u.UserID != 1 {
		panic("Go reopen failed")
	}
	check(database.Close(db))
}

func seedIndex(root string) {
	idx, err := mailindex.Open(root, account)
	check(err)
	box := model.IndexMailbox{ID: "m1", Name: "INBOX", UIDValidity: 77, UIDNext: 43, HighestModSeq: 999}
	_, err = idx.Write(func(tx *mailindex.Tx) error {
		if err := tx.CreateMailbox(&box); err != nil {
			return err
		}
		if err := tx.CreateMailbox(&model.IndexMailbox{ID: "hidden", Name: "hidden", Hidden: true}); err != nil {
			return err
		}
		if err := tx.CreateEmail(&model.IndexEmail{ID: "e1", MessageID: "message@example.invalid", Size: 100, Keywords: "{}"}, nil, "m1", 42, 999); err != nil {
			return err
		}
		tx.SetReady()
		return nil
	})
	check(err)
	// Pin the journal independently of wall clock and random IDs. Multiple
	// records for one ID span the original 1,000-row SQL batch boundary.
	changes := []model.IndexChange{}
	add := func(typ, id, kind string) {
		changes = append(changes, model.IndexChange{Seq: int64(len(changes) + 1), Type: typ, ObjectID: id, Kind: kind})
	}
	add("Thread", "t1", "updated")
	add("Mailbox", "hidden", "created")
	add("Mailbox", "m1", "counts")
	add("Email", "e2", "created")
	add("Email", "e2", "destroyed")
	add("Email", "e1", "updated")
	add("Email", "old", "destroyed")
	add("Mailbox", "m2", "updated")
	add("Thread", "t2", "created")
	add("Mailbox", "hidden", "counts")
	for range 1001 {
		add("Email", "e1", "updated")
	}
	add("Email", "next", "created")
	add("Email", "next", "updated")
	add("Mailbox", "m1", "counts")
	check(idx.DB().CreateInBatches(changes, 100).Error)
	n := int64(len(changes))
	check(idx.DB().Model(&model.IndexMeta{}).Where("id = 1").Updates(map[string]any{
		"generation": 1700000001, "seq": n, "min_seq": 2, "thread_seq": 9, "email_seq": n - 1, "mailbox_seq": n,
	}).Error)
	check(idx.Close())
}

func cases(root string, cursors map[string]string) ([]any, []any) {
	idx, err := mailindex.Open(root, account)
	check(err)
	var box model.IndexMailbox
	check(idx.DB().First(&box, "id = ?", "m1").Error)
	var membership model.IndexMembership
	check(idx.DB().First(&membership, "mailbox_id = ? AND uid = ?", "m1", 42).Error)
	if box.UIDValidity != 77 || box.UIDNext != 43 || box.HighestModSeq != 999 || membership.EmailID != "e1" {
		panic("sync cursor or identity changed")
	}
	f := fixture{idx: idx}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := jmapserver.New(jmapserver.Options{BaseURL: "https://example.invalid", DataDir: root, Auth: f, Accounts: f, Log: log})
	check(err)
	srv.RegisterCapability(mail.Capability, struct{}{})
	cache, err := mail.NewCache(filepath.Join(root, "cache"), 0)
	check(err)
	svc, err := mail.New(mail.Options{Upstreams: f, Log: log, Cache: cache, Uploads: srv.Uploads()})
	check(err)
	svc.Register(srv)
	var out []any
	for _, typ := range mailindex.Types {
		sinceStates := []string{"bad", "1700000000-2", "1700000001-0", "1700000001-1", "1700000001-2", "1700000001-5", "1700000001-8", "1700000001-1009", "1700000001-9999", "+1700000001-02"}
		if cursors != nil {
			sinceStates = []string{cursors[typ]}
		}
		for _, since := range sinceStates {
			for _, max := range []any{nil, 0, 1, 2, 3, 5001} {
				args := map[string]any{"accountId": account, "sinceState": since, "maxChanges": max}
				request, err := json.Marshal(map[string]any{"using": []string{jmapserver.CoreCapability, mail.Capability}, "methodCalls": []any{[]any{typ + "/changes", args, "c1"}}})
				check(err)
				rec := httptest.NewRecorder()
				srv.API(rec, httptest.NewRequest("POST", "/jmap/api", bytes.NewReader(request)))
				var res struct {
					MethodResponses [][]any `json:"methodResponses"`
				}
				check(json.Unmarshal(rec.Body.Bytes(), &res))
				if rec.Code != 200 || len(res.MethodResponses) != 1 {
					panic("unexpected Go response")
				}
				out = append(out, map[string]any{"object": typ, "args": args, "response": res.MethodResponses[0]})
			}
		}
	}
	var wire []any
	if cursors == nil {
		wire = protocolCases(root, idx, log, svc)
	} else {
		wire = metadataCases(srv, cursors)
	}
	srv.Close()
	check(idx.Close())
	return out, wire
}

func main() {
	root, err := os.MkdirTemp("", "gateway-fixture-")
	check(err)
	defer os.RemoveAll(root)
	if len(os.Args) == 2 && os.Args[1] == "default-writes" {
		syntheticDefaultWrites(root)
		return
	}
	mainDB(root, true)
	seedIndex(root)
	if len(os.Args) == 2 && os.Args[1] == "keyword-set-wire" {
		keywordSetWire(root)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "keywords" {
		keywordCases(root)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "app-auth" {
		syntheticAppPasswords(root)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "mailbox-query" {
		syntheticQueries(root)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "thread-get" {
		syntheticThreads(root, false)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "email-query" {
		syntheticThreads(root, true)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "admin-reads" {
		syntheticAdminReads(root)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "boot-inbox" {
		bootInbox(root)
		return
	}
	before, wire := cases(root, nil)
	catalog := catalogCases(root)
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"root": root, "cases": before, "wire": wire, "catalog": catalog}))
	// Flush the databases and wait until Rust has closed both read sessions.
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "reopen\n" {
		return
	}
	mainDB(root, false)
	after, again := cases(root, nil)
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(wire, again) || !reflect.DeepEqual(catalog, catalogCases(root)) {
		panic("Go rollback changed responses")
	}
	fmt.Println("rollback-ok")
}

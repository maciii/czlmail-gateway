package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	"github.com/woodchen-ink/czlmail-gateway/database"
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/pkg/crypto"
	"github.com/woodchen-ink/czlmail-gateway/service"
)

const mockPrefix = "abcdefgh"
const mockPassword = "czl_abcdefgh_abcdefghijklmnopqrstuvwxyz234567"
const mockEmail = "demo@example.invalid"

func syntheticAppPasswords(root string) {
	db, err := database.Open(root)
	check(err)
	indexes := []struct {
		prefix, publicID, hash string
		owner                  uint
	}{
		{mockPrefix, "synthetic-device", "", 1},
		{"bcdefghi", "synthetic-disabled-device", "", 0},
		{"cdefghij", "synthetic-revoked-device", "", 1},
		{"defghijk", "synthetic-bad-hash", "invalid-fixture-hash", 1},
		{"efghijkl", "synthetic-missing-owner", "", 500},
	}
	hash, err := crypto.HashPassword(strings.Replace(mockPassword, mockPrefix, "cdefghij", 1))
	check(err)
	u := model.User{PublicID: "disabled-synthetic", Name: "Disabled in fixture", Email: "disabled@example.invalid", Role: "user", Disabled: true, PasswordHash: "unused"}
	check(db.Create(&u).Error)
	indexes[1].owner = u.ID
	// Deliberately set the same hash in the admin record: no AppPassword
	// should ever fall back to verifying the administrative hash.
	check(db.Model(&model.User{}).Where("id = ?", 1).Update("password_hash", hash).Error)
	for _, item := range indexes {
		encoded := item.hash
		if encoded == "" {
			encoded, err = crypto.HashPassword(strings.Replace(mockPassword, mockPrefix, item.prefix, 1))
			check(err)
		}
		check(db.Create(&model.AppPassword{PublicID: item.publicID, Name: "Synthetic fixture only", UserID: item.owner, Prefix: item.prefix, Hash: encoded}).Error)
	}
	check(db.Where("public_id = ?", indexes[2].publicID).Delete(&model.AppPassword{}).Error)
	cases := [][2]string{
		{mockEmail, mockPassword},
		{"  DEMO@EXAMPLE.INVALID  ", mockPassword},
		{"wrong@example.invalid", mockPassword},
		{mockEmail, strings.TrimSuffix(mockPassword, "7") + "2"},
		{mockEmail, strings.Replace(mockPassword, mockPrefix, "zbcdefgh", 1)},
		{mockEmail, strings.Replace(mockPassword, mockPrefix, "cdefghij", 1)},
		{mockEmail, strings.Replace(mockPassword, mockPrefix, "defghijk", 1)},
		{mockEmail, strings.Replace(mockPassword, mockPrefix, "efghijkl", 1)},
		{"disabled@example.invalid", strings.Replace(mockPassword, mockPrefix, "bcdefghi", 1)},
		{mockEmail, "admin-only"},
		{"", mockPassword},
		{strings.Repeat("a", 255), mockPassword},
		{mockEmail, "czl_ABCDEFGH_abcdefghijklmnopqrstuvwxyz234567"},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	records := make([]any, 0, len(cases))
	for _, c := range cases {
		// In-memory Go oracle only. Each run starts fresh: cache and limiter
		// state are not part of the new Rust verifier boundary.
		a := service.NewBasicAuthenticator(db, service.NewRateLimiter(), service.NewInvalidations(), func(*http.Request) string { return "192.0.2.1" }, log)
		req := httptest.NewRequest("GET", "/jmap/session", nil)
		req.SetBasicAuth(c[0], c[1])
		got, err := a.AuthenticateCredential(req)
		var accepted any
		if err == nil {
			accepted = map[string]any{"user": got.UserPublicID, "device": got.AppPasswordID}
		}
		records = append(records, map[string]any{"username": c[0], "password": c[1], "accepted": accepted})
	}
	wire := authWireCases(root, db)
	// Close original DB so Rust can compare the DB bytes on a stable snapshot.
	check(database.Close(db))
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"root": root, "cases": records, "wire": wire}))
	input, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || input != "reopen\n" {
		return
	}
	mainDB(root, false)
	reopened, err := database.Open(root)
	check(err)
	a := service.NewBasicAuthenticator(reopened, service.NewRateLimiter(), service.NewInvalidations(), func(*http.Request) string { return "192.0.2.1" }, log)
	req := httptest.NewRequest("GET", "/jmap/session", nil)
	req.SetBasicAuth(mockEmail, mockPassword)
	cred, err := a.AuthenticateCredential(req)
	check(err)
	if cred.UserPublicID != "demo" || cred.AppPasswordID != "synthetic-device" {
		panic("Go credential after reopen differed")
	}
	check(database.Close(reopened))
	fmt.Println("rollback-ok")
}

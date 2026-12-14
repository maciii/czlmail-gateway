package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"time"

	"github.com/woodchen-ink/czlmail-gateway/database"
	"github.com/woodchen-ink/czlmail-gateway/handler"
	"github.com/woodchen-ink/czlmail-gateway/middleware"
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/service"
)

func syntheticAdminReads(root string) {
	db, err := database.Open(root)
	check(err)
	at := time.Date(2026, 3, 2, 1, 2, 3, 123_000_000, time.FixedZone("fixture", 8*60*60))
	check(db.Model(&model.User{}).Where("public_id = ?", "demo").Updates(map[string]any{"created_at": at, "last_login_at": at}).Error)
	other := model.User{PublicID: "other", Email: "other@example.invalid", Name: "Other local case", Role: "user", PasswordHash: "synthetic-unused"}
	check(db.Create(&other).Error)
	for _, a := range []model.AppPassword{
		{PublicID: "device-old", UserID: 1, Name: "Old", Prefix: "aaaaaaaa", Hash: "synthetic-unused", CreatedAt: at},
		{PublicID: "device-new", UserID: 1, Name: "New", Prefix: "bbbbbbbb", Hash: "synthetic-unused", CreatedAt: at, LastUsedAt: &at, LastUsedIP: "192.0.2.1"},
	} {
		check(db.Create(&a).Error)
	}
	check(database.Close(db))
	wire := adminReadWire(root)
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"root": root, "wire": wire}))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "reopen\n" {
		return
	}
	if !reflect.DeepEqual(wire, adminReadWire(root)) {
		panic("Go admin read changed after reopen")
	}
	fmt.Println("rollback-ok")
}

func adminReadWire(root string) []any {
	db, err := database.Open(root)
	check(err)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := handler.Admin{Accounts: service.NewAccounts(db, nil, service.NewRateLimiter(), service.NewInvalidations(), log), Log: log, SecureCookies: true}
	resolve := middleware.RequireSession(func(token string) (*service.AdminPrincipal, error) {
		switch token {
		case "demo", "other":
			var u model.User
			if err := db.First(&u, "public_id = ?", token).Error; err != nil {
				return nil, err
			}
			return &service.AdminPrincipal{User: u, SessionID: 1}, nil
		case "store":
			return nil, errors.New("synthetic store unavailable")
		default:
			return nil, service.ErrUnauthenticated
		}
	})
	cases := [][2]string{
		{"/api/admin/me", "demo"}, {"/api/admin/me", "other"}, {"/api/admin/me", "missing"},
		{"/api/admin/app-passwords", "demo"}, {"/api/admin/app-passwords", "other"}, {"/api/admin/app-passwords", "store"},
	}
	var out []any
	for _, c := range cases {
		req := httptest.NewRequest("GET", c[0], nil)
		req.AddCookie(&http.Cookie{Name: middleware.SessionCookie, Value: c[1]})
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "synthetic-present"})
		recorder := httptest.NewRecorder()
		var method http.HandlerFunc = a.Me
		if c[0] == "/api/admin/app-passwords" {
			method = a.ListAppPasswords
		}
		resolve(method).ServeHTTP(recorder, req)
		var body any
		check(json.Unmarshal(recorder.Body.Bytes(), &body))
		out = append(out, map[string]any{"path": c[0], "case": c[1], "status": recorder.Code, "body": body, "headers": recorder.Header()})
	}
	check(database.Close(db))
	return out
}

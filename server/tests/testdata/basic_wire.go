package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"gorm.io/gorm"
)

type basicWireAuth struct{ basic *service.BasicAuthenticator }

func (a basicWireAuth) Authenticate(r *http.Request) (string, error) { return a.basic.Authenticate(r) }
func (a basicWireAuth) AuthenticateWithCredential(r *http.Request) (string, string, error) {
	c, e := a.basic.AuthenticateCredential(r)
	return c.UserPublicID, c.AppPasswordID, e
}

func authWireCases(root string, db *gorm.DB) []any {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const base = "https://local.invalid/base"
	accounts := service.NewUpstreamAccounts(db, &service.UpstreamManager{}, base+"/admin/")
	const postBody = `{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"note":"ordinary"}, "first"],["Core/echo",{"#note":{"resultOf":"first","name":"Core/echo","path":"/note"}},"second"],["Missing/read",{},"third"]]}`
	token := func(username, password string) string {
		request := httptest.NewRequest("GET", "/jmap/session", nil)
		request.SetBasicAuth(username, password)
		return request.Header.Get("Authorization")
	}
	canonical := token(mockEmail, mockPassword)
	cases := []struct{ path, header, body string }{
		{"/jmap/session", canonical, ""},
		{"/jmap/session", "bAsIc " + strings.TrimPrefix(canonical, "Basic "), ""},
		{"/jmap/api", token("  DEMO@EXAMPLE.INVALID  ", mockPassword), postBody},
		{"/jmap/api", canonical, "{"},
		{"/jmap/session", "", ""},
		{"/jmap/session", "Bearer synthetic", ""},
		{"/jmap/session", "Basic invalid-token", ""},
		{"/jmap/session", "Basic  " + strings.TrimPrefix(canonical, "Basic "), ""},
		{"/jmap/api", token(mockEmail, "wrong-synthetic"), "{"},
	}
	out := make([]any, 0, len(cases))
	for _, c := range cases {
		auth := basicWireAuth{service.NewBasicAuthenticator(db, service.NewRateLimiter(), service.NewInvalidations(), func(*http.Request) string { return "192.0.2.1" }, log)}
		srv, err := jmapserver.New(jmapserver.Options{BaseURL: base, DataDir: root, Auth: auth, Accounts: accounts, Log: log})
		check(err)
		srv.RegisterCapability(service.MailCapability, struct{}{})
		calls := make([]any, 0)
		srv.Register("Core/echo", jmapserver.CoreCapability, func(_ context.Context, call *jmapserver.Call) (any, error) {
			calls = append(calls, map[string]string{"user": call.UserID, "device": call.CredentialID, "method": call.Name, "id": call.CallID})
			return call.Args, nil
		})
		method := "GET"
		if c.path == "/jmap/api" {
			method = "POST"
		}
		req := httptest.NewRequest(method, c.path, strings.NewReader(c.body))
		if c.header != "" {
			req.Header.Set("Authorization", c.header)
		}
		rec := httptest.NewRecorder()
		if method == "GET" {
			srv.Session(rec, req)
		} else {
			srv.API(rec, req)
		}
		var response any
		check(json.Unmarshal(rec.Body.Bytes(), &response))
		out = append(out, map[string]any{"method": method, "path": c.path, "authorization": c.header, "body": c.body, "status": rec.Code, "headers": rec.Header(), "response": response, "calls": calls})
		srv.Close()
	}
	return out
}

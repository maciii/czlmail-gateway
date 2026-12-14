package main

import (
	"encoding/json"
	"github.com/woodchen-ink/czlmail-gateway/pkg/jmapserver"
	"github.com/woodchen-ink/czlmail-gateway/service/mail"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
	"log/slog"
	"net/http/httptest"
	"strings"
)

func protocolCases(root string, idx *mailindex.Store, log *slog.Logger, svc *mail.Service) []any {
	var out []any
	for _, scenario := range []string{"rejected", "throttled", "empty", "mailbox"} {
		who := fixture{idx: idx, scenario: scenario}
		srv, err := jmapserver.New(jmapserver.Options{BaseURL: "https://example.invalid", DataDir: root, Auth: who, Accounts: who, Log: log})
		check(err)
		srv.RegisterCapability(mail.Capability, struct{}{})
		svc.Register(srv)
		record := func(body string) {
			rec := httptest.NewRecorder()
			if body == "" {
				srv.Session(rec, httptest.NewRequest("GET", "/jmap/session", nil))
			} else {
				srv.API(rec, httptest.NewRequest("POST", "/jmap/api", strings.NewReader(body)))
			}
			var result any
			check(json.Unmarshal(rec.Body.Bytes(), &result))
			out = append(out, map[string]any{"scenario": scenario, "input": body, "status": rec.Code, "headers": rec.Header(), "result": result})
		}
		record("")
		record(`{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/changes",{"accountId":"test_A-1","sinceState":"1700000001-2"},"c1"]]}`)
		if scenario == "mailbox" {
			for _, input := range []string{
				`{`, `[]`, `{}`, `{"using":null,"methodCalls":[]}`, `{"using":1,"methodCalls":[]}`,
				`{"using":["unknown"],"methodCalls":[]}`, `{"using":[],"methodCalls":[1]}`,
				`{"using":[],"methodCalls":[["Core/echo",[],"c1"]]}`,
				`{"using":[],"methodCalls":[[1,{},"c1"]]}`,
				`{"using":[],"methodCalls":[["Core/echo",{},3]]}`,
				`{"using":[],"methodCalls":[` + strings.Repeat(`[],`, 16) + `[]]}`,
				`{"using":[],"methodCalls":[],"createdIds":{"x":"e1"}}`,
				`{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Email/changes",{},"c0"],["Other/test",{},"c1"]]}`,
				`{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/changes",{"accountId":"other"},"0"],["Email/changes",{"accountId":42},"1"],["Email/changes",{"maxChanges":-1},"2"],["Email/changes",{"sinceState":"bad","accountId":"test_A-1"},"3"]]}`,
				`{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[
          ["Core/echo",{"id":"test_A-1","state":"1700000001-2"},"a"],
          ["Mailbox/changes",{"#accountId":{"resultOf":"a","name":"Core/echo","path":"/id"},"#sinceState":{"resultOf":"a","name":"Core/echo","path":"/state"},"maxChanges":1},"b"],
          ["Mailbox/changes",{"accountId":"test_A-1","#sinceState":{"resultOf":"b","name":"Mailbox/changes","path":"/newState"}},"c"],
          ["Core/echo",{"#updates":{"resultOf":"c","name":"Mailbox/changes","path":"/updated"}},"d"]]}`,
				`{"using":["urn:ietf:params:jmap:core"],"methodCalls":[
          ["Core/echo",{"rows":[{"a/b":["x","y"]},{"a/b":["z"]}],"~key":"t","*":"literal"},"a"],
          ["Core/echo",{"#all":{"resultOf":"a","name":"Core/echo","path":"/rows/*/a~1b"},"#other":{"resultOf":"a","name":"Core/echo","path":"/~0key"}},"b"],
          ["Core/echo",{"#item":{"resultOf":"b","name":"Core/echo","path":"/all/1"}},"c"],
          ["Core/echo",{"#x":{"resultOf":"a","name":"Core/echo","path":"/rows/01"}},"d"],
          ["Core/echo",{"#x":{"resultOf":"a","name":"Nope","path":""}},"e"],
          ["Core/echo",{"#x":{"resultOf":"a","name":"Core/echo","path":"/missing"}},"f"],
          ["Core/echo",{"#x":{"resultOf":"a","name":"Core/echo","path":"/rows/9"}},"g"],
          ["Core/echo",{"#x":{"resultOf":"never","name":"Core/echo"}},"h"],
          ["Core/echo",{"#x":null},"i"],
          ["Core/echo",{"#x":{"resultOf":"a","name":"Core/echo"},"x":true},"j"]]}`,
			} {
				record(input)
			}
		}
		srv.Close()
	}
	return out
}

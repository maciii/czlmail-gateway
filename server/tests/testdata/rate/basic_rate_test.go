package service

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

type rateStep struct {
	Millis  int64  `json:"ms"`
	User    string `json:"user"`
	IP      string `json:"ip"`
	Outcome string `json:"outcome"`
	Retry   int    `json:"retry"`
}

// Runs the unchanged private Go bucket methods, with an injected clock and
// predeclared results. No listeners, requests, hashes or credentials.
func TestRustBasicAdmissionOracle(t *testing.T) {
	const p1 = "192.0.2.1"
	const p2 = "192.0.2.2"
	s := func(ms int64, user, ip, outcome string) rateStep {
		return rateStep{Millis: ms, User: user, IP: ip, Outcome: outcome}
	}
	user := []rateStep{s(0, " one@example.invalid ", p1, "accepted"), s(0, "one@example.invalid", p1, "storeFailure")}
	for range 8 {
		user = append(user, s(0, "one@example.invalid", p1, "denied"))
	}
	user = append(user, s(0, "ONE@EXAMPLE.INVALID", p2, "denied"), s(0, "one@example.invalid", p1, "denied"),
		s(0, "one@example.invalid", p2, "denied"), s(10_000, "neighbor@example.invalid", p2, "denied"),
		s(59_999, "one@example.invalid", p1, "denied"), s(60_000, "one@example.invalid", p1, "accepted"),
		s(60_000, "one@example.invalid", p1, "denied"), s(60_001, "one@example.invalid", p1, "denied"))
	var peer []rateStep
	for _, key := range []string{"one", "two", "three"} {
		for range 10 {
			peer = append(peer, s(0, key+"@example.invalid", p1, "denied"))
		}
	}
	peer = append(peer, s(0, "four@example.invalid", p1, "denied"), s(0, "four@example.invalid", p2, "denied"),
		s(0, "one@example.invalid", p1, "denied"), s(9_500, "four@example.invalid", p1, "denied"),
		s(10_000, "four@example.invalid", p1, "accepted"), s(10_000, "four@example.invalid", p1, "denied"),
		s(12_000, "four@example.invalid", p1, "denied"), s(600_000, "one@example.invalid", p1, "accepted"))
	scenarios := [][]rateStep{user, peer}
	for _, scenario := range scenarios {
		now := time.Unix(1_700_000_000, 0)
		l := NewRateLimiter()
		l.now = func() time.Time { return now }
		for i := range scenario {
			step := &scenario[i]
			now = time.UnixMilli(1_700_000_000_000 + step.Millis)
			res, err := l.take(limitKey{"basic:user:" + NormalizeEmail(step.User), LimitBasicUser}, limitKey{"basic:ip:" + step.IP, LimitBasicIP})
			if err != nil {
				step.Retry = err.(*RateLimitError).RetryAfterSeconds()
			} else if strings.EqualFold(step.Outcome, "accepted") || step.Outcome == "storeFailure" {
				res.refund()
			}
		}
	}
	f, err := os.Create(os.Getenv("CZL_BASIC_ORACLE"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.NewEncoder(f).Encode(scenarios); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

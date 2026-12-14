package submission_test

import (
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"git.sr.ht/~rockorager/go-jmap"
	"git.sr.ht/~rockorager/go-jmap/mail"
	"git.sr.ht/~rockorager/go-jmap/mail/email"
	"git.sr.ht/~rockorager/go-jmap/mail/emailsubmission"
	goimap "github.com/emersion/go-imap/v2"

	"github.com/woodchen-ink/czlmail-gateway/initapp"
	"github.com/woodchen-ink/czlmail-gateway/pkg/gatewaytest"
	"github.com/woodchen-ink/czlmail-gateway/pkg/imaptest"
	"github.com/woodchen-ink/czlmail-gateway/pkg/smtptest"
	"github.com/woodchen-ink/czlmail-gateway/service/submission"
)

// Exchange stores an appended draft again shortly after the APPEND when another
// client of the mailbox (Outlook, a phone) touches it: the message gets a new
// UID in Drafts and the old one is expunged. When that happens while the gateway
// is sending, the move to Sent used the old UID, moved nothing, and the sent
// message stayed in Drafts. Here the server re-saves the draft while the SMTP
// DATA is accepted, then the czlmail send flow must still file it in Sent.
func TestSendFilesDraftResavedDuringSend(t *testing.T) {
	dov := imaptest.DovecotBasic(t)
	fake := smtptest.NewFake(t)
	gw := gatewaytest.StartWith(t, initapp.Options{Submission: submission.Options{
		SentCopyWait: 2 * time.Second, RetryDelays: []time.Duration{20 * time.Millisecond},
	}})
	cred := gw.NewUser(t)
	user := dov.NewUser(t)
	box := user.Dial(t)
	gw.AllowPrivateNetworks(t)
	body := gatewaytest.IMAPUpstreamBody(user)
	host, port, _ := net.SplitHostPort(fake.Addr)
	p, _ := strconv.Atoi(port)
	body["smtp"] = map[string]any{"host": host, "port": p, "tls": "plain", "username": user.Name, "password": "any"}
	body["sentCopy"] = "gateway"
	acct := gw.CreateUpstream(t, cred, body)
	gw.WaitUpstream(t, cred, acct, "ok", 30*time.Second)
	h := &harness{t: t, gw: gw, cred: cred, user: user, box: box, acct: acct, email: body["email"].(string)}

	// The re-save: copy the draft within Drafts (new UID) and expunge the original.
	var mu sync.Mutex
	var resaved []goimap.UID
	var hookErr error
	fake.Reply = func(verb, _ string) string {
		if verb != "DATA" {
			return ""
		}
		mu.Lock()
		defer mu.Unlock()
		c := box.C
		if _, err := c.Select("Drafts", nil).Wait(); err != nil {
			hookErr = err
			return ""
		}
		found, err := c.UIDSearch(&goimap.SearchCriteria{}, nil).Wait()
		if err != nil {
			hookErr = err
			return ""
		}
		for _, uid := range found.AllUIDs() {
			cp, err := c.Copy(goimap.UIDSetNum(uid), "Drafts").Wait()
			if err != nil {
				hookErr = err
				return ""
			}
			if err := c.Store(goimap.UIDSetNum(uid), &goimap.StoreFlags{Op: goimap.StoreFlagsAdd, Silent: true, Flags: []goimap.Flag{goimap.FlagDeleted}}, nil).Close(); err != nil {
				hookErr = err
				return ""
			}
			if err := c.UIDExpunge(goimap.UIDSetNum(uid)).Close(); err != nil {
				hookErr = err
				return ""
			}
			if n, _ := cp.DestUIDs.Nums(); len(n) == 1 {
				resaved = append(resaved, n[0])
			}
		}
		_ = c.Unselect().Wait()
		return ""
	}

	c := gw.Client(t, cred)
	a := jmap.ID(acct)
	drafts, sent := jmap.ID(h.mailboxID("drafts")), jmap.ID(h.mailboxID("sent"))
	req := &jmap.Request{}
	req.Invoke(&email.Set{Account: a, Create: map[jmap.ID]*email.Email{"draft": {
		MailboxIDs: map[jmap.ID]bool{drafts: true},
		Keywords:   map[string]bool{"$draft": true, "$seen": true},
		From:       []*mail.Address{{Name: "Sender", Email: h.email}},
		To:         []*mail.Address{{Email: "rcpt@example.test"}},
		Subject:    "resaved draft",
		BodyValues: map[string]*email.BodyValue{"t": {Value: "hello"}},
		TextBody:   []*email.BodyPart{{PartID: "t", Type: "text/plain"}},
	}}})
	req.Invoke(&emailsubmission.Set{
		Account: a,
		Create: map[jmap.ID]*emailsubmission.EmailSubmission{"sub": {
			IdentityID: jmap.ID(h.identityID()), EmailID: "#draft",
		}},
		OnSuccessUpdateEmail: map[jmap.ID]jmap.Patch{"#sub": {
			"keywords/$draft": nil, "mailboxIds/" + string(drafts): nil, "mailboxIds/" + string(sent): true,
		}},
	})
	resp := gatewaytest.Do(t, c, req)

	mu.Lock()
	if hookErr != nil || len(resaved) != 1 {
		mu.Unlock()
		t.Fatalf("re-saving the draft on the server: %v (new UIDs %v)", hookErr, resaved)
	}
	mu.Unlock()
	if len(fake.Messages()) != 1 {
		t.Fatalf("sent %d messages, want 1", len(fake.Messages()))
	}
	created, ok := resp.Responses[0].Args.(*email.SetResponse)
	if !ok || created.Created["draft"] == nil {
		t.Fatalf("Email/set: %#v", resp.Responses[0].Args)
	}
	draftID := created.Created["draft"].ID
	if len(resp.Responses) < 3 {
		t.Fatalf("no implicit Email/set: %d responses", len(resp.Responses))
	}
	up, ok := resp.Responses[2].Args.(*email.SetResponse)
	if !ok {
		t.Fatalf("implicit Email/set: %#v", resp.Responses[2].Args)
	}
	if _, ok := up.Updated[draftID]; !ok {
		t.Fatalf("implicit Email/set did not update %s: updated %v, notUpdated %v", draftID, up.Updated, up.NotUpdated)
	}

	if uids := box.UIDs("Drafts"); len(uids) != 0 {
		t.Errorf("Drafts on the server still holds %v", uids)
	}
	if uids := box.UIDs("Sent"); len(uids) != 1 {
		t.Errorf("Sent on the server holds %v, want one message", uids)
	}
	get := &jmap.Request{}
	get.Invoke(&email.Get{Account: a, IDs: []jmap.ID{draftID}, Properties: []string{"mailboxIds", "keywords"}})
	resp = gatewaytest.Do(t, c, get)
	got := resp.Responses[0].Args.(*email.GetResponse)
	if len(got.List) != 1 || len(got.List[0].MailboxIDs) != 1 || !got.List[0].MailboxIDs[sent] || got.List[0].Keywords["$draft"] {
		t.Fatalf("after sending: %+v (not found %v)", got.List, got.NotFound)
	}
}

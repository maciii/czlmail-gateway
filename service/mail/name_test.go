package mail

import (
	"testing"

	"github.com/woodchen-ink/czlmail-gateway/pkg/imapc"
)

func TestPartName(t *testing.T) {
	cases := []struct {
		desc       string
		params     map[string]string
		dispParams map[string]string
		want       string
	}{
		{"plain filename", map[string]string{"name": "report.pdf"}, map[string]string{"filename": "report.pdf"}, "report.pdf"},
		// Exchange's BODYSTRUCTURE: the "*" is gone, the value is still encoded.
		{"exchange bare extended value",
			map[string]string{"name": "=?UTF-8?Q?r=C3=A9sum=C3=A9_2=2Epdf?="},
			map[string]string{"filename": "UTF-8''r%C3%A9sum%C3%A9%202.pdf", "size": "1234"}, "résumé 2.pdf"},
		{"bare extended value, lower-case charset and language",
			nil, map[string]string{"filename": "utf-8'cs'%C5%BElu%C5%A5ou%C4%8Dk%C3%BD.pdf"}, "žluťoučký.pdf"},
		{"bare extended value in a legacy charset",
			nil, map[string]string{"filename": "iso-8859-2''%BElu%BBou%E8k%FD.txt"}, "žluťoučký.txt"},
		{"starred parameter", nil, map[string]string{"filename*": "utf-8''na%C3%AFve.txt"}, "naïve.txt"},
		{"starred parameter in a legacy charset", nil, map[string]string{"filename*": "windows-1250''%9Elu%9Dou%E8k%FD.txt"}, "žluťoučký.txt"},
		{"continuations", nil, map[string]string{"filename*0*": "utf-8''a%C3%A9", "filename*1": "b.txt"}, "aéb.txt"},
		{"encoded word in name", map[string]string{"name": "=?UTF-8?B?xI1hag==?=.txt"}, nil, "čaj.txt"},
		{"apostrophes in an ordinary name", nil, map[string]string{"filename": "Mac's 'draft'.pdf"}, "Mac's 'draft'.pdf"},
		{"unknown charset is left alone", nil, map[string]string{"filename": "notes'v2'final.txt"}, "notes'v2'final.txt"},
		{"bad escape is left alone", nil, map[string]string{"filename": "utf-8''100%.txt"}, "utf-8''100%.txt"},
	}
	for _, c := range cases {
		p := &part{node: &imapc.BodyPart{Type: "application", Subtype: "pdf", Params: c.params, DispParams: c.dispParams}}
		if got := p.name(); got != c.want {
			t.Errorf("%s: name() = %q, want %q", c.desc, got, c.want)
		}
	}
}

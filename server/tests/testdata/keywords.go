package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/service/mailindex"
)

type operation struct {
	UID      uint32
	Keywords mailindex.Keywords
	ModSeq   uint64
}

// The Go-only control and Rust candidate start with the exact same index,
// including the random thread ID and all timestamps. No external paths.
func keywordCases(root string) {
	idx, err := mailindex.Open(root, account)
	check(err)
	var e model.IndexEmail
	check(idx.DB().First(&e, "id = ?", "e1").Error)
	_, err = idx.Write(func(tx *mailindex.Tx) error {
		if err := tx.CreateMailbox(&model.IndexMailbox{ID: "archive", Name: "Archive", Virtual: true}); err != nil {
			return err
		}
		if err := seedFolders(tx); err != nil {
			return err
		}
		if err := tx.CreateEmail(&model.IndexEmail{ID: "sibling", Seen: true, Keywords: mailindex.Keywords{"$seen": true}.JSON(), ThreadID: e.ThreadID, Subject: "unchanged", Size: 101, ReceivedAt: time.Unix(1700000000, 0).UTC()}, []string{"message@example.invalid"}, "archive", 11, 700); err != nil {
			return err
		}
		if err := tx.DB().Create(&model.IndexEmail{ID: "orphan", ThreadID: e.ThreadID, OrphanedFrom: "archive", Keywords: "{}"}).Error; err != nil {
			return err
		}
		if err := tx.DB().Create(&model.IndexMembership{MailboxID: "m1", UID: 40, EmailID: "orphan", ModSeq: 12}).Error; err != nil {
			return err
		}
		return tx.DB().Create(&model.IndexMembership{MailboxID: "hidden", UID: 14, EmailID: e.ID, ModSeq: 850}).Error
	})
	check(err)
	floor := idx.Meta().Seq
	check(idx.Close())
	control := filepath.Join(root, "go")
	check(os.MkdirAll(filepath.Join(control, "upstreams"), 0700))
	indexPath := filepath.Join("upstreams", account+".sqlite")
	source, err := os.ReadFile(filepath.Join(root, indexPath))
	check(err)
	check(os.WriteFile(filepath.Join(control, indexPath), source, 0600))
	ops := []operation{
		{42, mailindex.Keywords{"$seen": true}, 1000},
		{42, mailindex.Keywords{"$seen": true}, 1000}, // duplicate
		{42, mailindex.Keywords{}, 999},               // stale
		{42, mailindex.Keywords{"$seen": true}, 1001}, // MODSEQ only
		{43, mailindex.Keywords{}, 2000},              // unknown UID
		{42, mailindex.Keywords{"$seen": true, "$flagged": true, "custom&tag": true, "$draft": false}, 0},
		{42, mailindex.Keywords{"$draft": true, "$answered": true}, 1002},
		{42, mailindex.Keywords{}, 1003},
	}
	out := json.NewEncoder(os.Stdout)
	input := bufio.NewScanner(os.Stdin)
	check(out.Encode(map[string]any{"root": root, "floor": floor, "count": len(ops)}))
	for _, op := range ops {
		idx, err = mailindex.Open(control, account)
		check(err)
		old := idx.States()
		changed, err := idx.Write(func(tx *mailindex.Tx) error { return tx.SetKeywords("m1", op.UID, op.Keywords, op.ModSeq) })
		check(err)
		states := idx.States()
		check(idx.Close())
		oracle, metadata := cases(control, old)
		started := time.Now().UTC()
		check(out.Encode(map[string]any{"op": op, "changed": changed, "states": states, "cases": oracle, "metadata": metadata}))
		if !input.Scan() || input.Text() != "committed" {
			return
		}
		idx, err = mailindex.Open(root, account)
		check(err)
		if !reflect.DeepEqual(idx.States(), states) || idx.Meta().UpdatedAt.Before(started) || idx.Meta().UpdatedAt.After(time.Now().UTC()) {
			panic("Go could not read Rust metadata")
		}
		var added []model.IndexChange
		check(idx.DB().Where("seq > ?", floor).Find(&added).Error)
		for _, row := range added {
			if !row.CreatedAt.Equal(idx.Meta().UpdatedAt) {
				panic("invalid timestamp")
			}
		}
		floor = idx.Meta().Seq
		check(idx.Close())
		actual, got := cases(root, old)
		if !reflect.DeepEqual(oracle, actual) || !reflect.DeepEqual(metadata, got) {
			panic("Go reopen changed JMAP result")
		}
	}
	// Revert to the old binary, write through it, and have Rust read again.
	for _, dir := range []string{control, root} {
		idx, err = mailindex.Open(dir, account)
		check(err)
		old := idx.States()
		changed, err := idx.Write(func(tx *mailindex.Tx) error { return tx.SetKeywords("m1", 42, mailindex.Keywords{"$seen": true}, 1004) })
		check(err)
		if len(changed) != 2 {
			panic("old writer did not advance")
		}
		check(idx.Close())
		if dir == control {
			oracle, _ := cases(dir, old)
			check(out.Encode(oracle))
		}
	}
	mainDB(root, false)
	check(out.Encode("rollback-ok"))
	input.Scan() // Keep temp files alive for Rust's last comparison.
}

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/woodchen-ink/czlmail-gateway/database"
	"github.com/woodchen-ink/czlmail-gateway/model"
	"github.com/woodchen-ink/czlmail-gateway/service"
	"github.com/woodchen-ink/czlmail-gateway/service/upstream"
	"gorm.io/gorm"
)

func seedDefaultStore(path string) *gorm.DB {
	db, err := database.Open(path)
	check(err)
	seed := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, u := range []model.User{
		{ID: 1, PublicID: "fixture-owner", Role: "owner", Name: "Owner", Email: "owner@example.invalid"},
		{ID: 2, PublicID: "fixture-admin", Role: "admin", Name: "Admin", Email: "admin@example.invalid"},
		{ID: 3, PublicID: "fixture-member", Role: "user", Name: "Member", Email: "member@example.invalid"},
		{ID: 4, PublicID: "fixture-other", Role: "user", Name: "Other", Email: "other@example.invalid"},
	} {
		check(db.Create(&u).Error)
	}
	for _, up := range []model.Upstream{
		{ID: 1, PublicID: "root-old", UserID: 1, IsDefault: true},
		{ID: 2, PublicID: "root-new", UserID: 1},
		{ID: 3, PublicID: "member-old", UserID: 3, IsDefault: true},
		{ID: 4, PublicID: "member-new", UserID: 3},
		{ID: 5, PublicID: "member-blocked", UserID: 3},
		{ID: 6, PublicID: "other-current", UserID: 4, IsDefault: true},
	} {
		up.Kind = "imap"
		up.Name = up.PublicID
		up.Email = "synthetic@example.invalid"
		up.UpdatedAt = seed
		check(db.Create(&up).Error)
	}
	check(db.Exec("CREATE TRIGGER fixture_reject_default BEFORE UPDATE OF is_default ON upstreams WHEN OLD.public_id='member-blocked' AND NEW.is_default=1 BEGIN SELECT RAISE(ABORT,'fixture interruption'); END").Error)
	return db
}

func defaultOracle(path string, db *gorm.DB) *service.Upstreams {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	settings, err := service.LoadSettings(db, nil)
	check(err)
	// Construct the original manager but do not Run or start any provider.
	manager := service.NewUpstreamManager(db, nil, settings, path, log, upstream.Timing{})
	return service.NewUpstreams(db, nil, settings, manager, log)
}

func defaultRows(db *gorm.DB) []any {
	var rows []model.Upstream
	check(db.Select("public_id", "user_id", "is_default", "updated_at").Order("id").Find(&rows).Error)
	out := make([]any, 0, len(rows))
	seed := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, r := range rows {
		out = append(out, map[string]any{"id": r.PublicID, "owner": r.UserID, "default": r.IsDefault, "touched": r.UpdatedAt.After(seed)})
	}
	return out
}
func setDefaultGo(svc *service.Upstreams, db *gorm.DB, who, target string) string {
	var u model.User
	check(db.Where("public_id = ?", who).First(&u).Error)
	view, err := svc.SetDefault(&u, target)
	if errors.Is(err, service.ErrUpstreamNotFound) {
		return "not_found"
	}
	if err != nil {
		return "store_failure"
	}
	if !view.IsDefault || view.PublicID != target {
		panic("unexpected Go upstream view")
	}
	return "committed"
}

func syntheticDefaultWrites(root string) {
	goPath, rustPath := filepath.Join(root, "go-control"), filepath.Join(root, "rust-subject")
	goDB, rustDB := seedDefaultStore(goPath), seedDefaultStore(rustPath)
	check(database.Close(rustDB))
	svc := defaultOracle(goPath, goDB)
	vectors := [][2]string{
		{"fixture-member", "other-current"}, {"fixture-admin", "root-new"},
		{"fixture-owner", "missing"}, {"fixture-member", "member-blocked"},
		{"fixture-admin", "member-new"}, {"fixture-owner", "root-new"}, {"fixture-admin", "member-new"},
	}
	var cases []any
	for _, v := range vectors {
		result := setDefaultGo(svc, goDB, v[0], v[1])
		cases = append(cases, map[string]any{"actor": v[0], "target": v[1], "result": result, "rows": defaultRows(goDB)})
	}
	last := defaultRows(goDB)
	check(database.Close(goDB))
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"fixture": root, "rust": rustPath, "cases": cases}))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "reopen\n" {
		return
	}
	rustDB, err = database.Open(rustPath)
	check(err)
	if !reflect.DeepEqual(last, defaultRows(rustDB)) {
		panic("original Go re-open did not see Rust's matching rows")
	}
	rustSvc := defaultOracle(rustPath, rustDB)
	if setDefaultGo(rustSvc, rustDB, "fixture-member", "member-old") != "committed" {
		panic("Go could not resume")
	}
	var actual model.Upstream
	check(rustDB.Where("public_id = ?", "member-old").First(&actual).Error)
	if !actual.IsDefault {
		panic("Go resumption was not durable")
	}
	check(database.Close(rustDB))
	fmt.Println("rollback-ok")
}

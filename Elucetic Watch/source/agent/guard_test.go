//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"elucetic-watch/guard"
)

func TestGuard(t *testing.T) {
	guardDir = t.TempDir()
	data, was := t.TempDir(), ""
	l := []guard.Entry{{IP: "203.0.113.9", Until: time.Now().Add(time.Hour)}, {IP: "127.0.0.1", Until: time.Now().Add(time.Hour)}, {IP: "198.51.100.5", Until: time.Now().Add(time.Hour)}}
	passOn(data, l, &was)
	if _, err := os.Stat(filepath.Join(data, "blocks.json")); err == nil {
		t.Fatal("a list was kept though nobody turned blocking on here")
	}
	b, _ := json.Marshal(guardConfig{List: filepath.Join(data, "blocks.json"), Never: []string{"198.51.100.0/24"}})
	_ = os.WriteFile(filepath.Join(guardDir, "guard.json"), b, 0o600)
	passOn(data, l, &was)
	var got []guard.Entry
	n := 0
	put := func(l []guard.Entry, _ time.Time) error { got = l; n++; return nil }
	for range 2 {
		if err := guardRun(t.Context(), guardDir, false, put); err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 || len(got) != 1 || got[0].IP != "203.0.113.9" {
		t.Error(n, got)
	}
	if s := blocking(); s["ok"] != true || s["note"] != "1 blocked now" {
		t.Error(s)
	}
}

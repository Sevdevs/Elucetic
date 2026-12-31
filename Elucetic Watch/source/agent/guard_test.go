//go:build linux

package main

import (
	"context"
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

// With -loop a new address is in the firewall within seconds, and out again when its time is over.
func TestGuardLoopIsQuick(t *testing.T) {
	guardDir = t.TempDir()
	list := filepath.Join(guardDir, "blocks.json")
	b, _ := json.Marshal(guardConfig{List: list})
	_ = os.WriteFile(filepath.Join(guardDir, "guard.json"), b, 0o600)
	ctx, stop := context.WithCancel(t.Context())
	got, ended := make(chan int, 10), make(chan struct{})
	defer func() { stop(); <-ended }() // it may be writing, and the folder goes away
	go func() {
		defer close(ended)
		_ = guardRun(ctx, guardDir, true, func(l []guard.Entry, _ time.Time) error { got <- len(l); return nil })
	}()
	want := func(n int, within time.Duration) {
		t.Helper()
		began := time.Now()
		for {
			select {
			case x := <-got:
				if x == n {
					return
				}
			case <-time.After(within - time.Since(began)):
				t.Fatalf("not %d blocked within %s", n, within)
			}
		}
	}
	want(0, 3*time.Second)
	b, _ = json.Marshal([]guard.Entry{{IP: "203.0.113.9", Until: time.Now().Add(5 * time.Second)}})
	_ = os.WriteFile(list, b, 0o600)
	want(1, 3*time.Second)
	want(0, 8*time.Second)
	if blocking()["ok"] != true {
		t.Error(blocking())
	}
}

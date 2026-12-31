package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHomeLines(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	for s, want := range map[string]string{
		"2026-12-31T11:59:00Z  bad  Sign-in failed for Ann from the Shop from 192.168.0.7: that name, password or code isn't right": kLoginFail + "|Ann from the Shop|192.168.0.7",
		"2026-12-31T11:59:00Z  bad  Sign-in failed for somebody who isn't in the list from 192.168.0.7: x":                          kLoginFail + "||192.168.0.7",
		"2026-12-31T11:59:00Z  bad  Sign-in failed for Ann: that name":                                                              kLoginFail + "|Ann|",
		"2026-12-31T11:59:00Z  ok   Ann signed in from 2001:db8::7":                                                                 kLoginOK + "|Ann|2001:db8::7",
		"2026-12-31T11:59:00Z  ok   Ann signed in":                                                                                  kLoginOK + "|Ann|",
		"2026-12-31T11:59:00Z  bad  Ann turned off sign-in":                                                                         kOther + "||",
		"2026-12-31T11:59:00Z  ok   Watch is running":                                                                               "",
		"nonsense": "",
	} {
		e, ok := parseHome(s, now)
		got := ""
		if ok {
			got = e.Kind + "|" + e.User + "|" + e.IP
		}
		if got != want {
			t.Errorf("%s\n%q, want %q", s, got, want)
		}
	}
}

// Guessing at Elucetic's own sign-in page is seen, and blocked when that is on.
func TestGuessingAtElucetic(t *testing.T) {
	h, home := hub(t), t.TempDir()
	h.set.Block = BlockSet{On: true, Minutes: 5, Inside: true}
	_ = os.MkdirAll(filepath.Join(home, "logs"), 0o700)
	f, _ := os.Create(filepath.Join(home, "logs", "elucetic.log"))
	fmt.Fprintln(f, "2026-01-01T00:00:00Z  bad  Sign-in failed for Old from 192.168.0.9: x")
	places := h.readHome(home, nil)
	for range 8 {
		fmt.Fprintf(f, "%s  bad  Sign-in failed for somebody who isn't in the list from 192.168.0.7: x\n", time.Now().Format(time.RFC3339))
	}
	_ = f.Close()
	h.readHome(home, places)
	if a := open(h)["brute-force"]; a == nil || a.Title != "Password guessing from 192.168.0.7" || len(h.blocks) != 1 || h.blocks[0].IP != "192.168.0.7" {
		t.Error("not seen or not blocked", a, h.blocks)
	}
}

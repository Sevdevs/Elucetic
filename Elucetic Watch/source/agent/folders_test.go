package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFolders(t *testing.T) {
	dir, d := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "a"), []byte("1"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "folders.txt"), []byte("\ufeff# shares\r\n"+d+"\r\n"), 0o600)
	out := make(chan Line)
	go folders(dir, out)
	time.Sleep(300 * time.Millisecond) // the starting point is written down
	if _, err := os.Stat(filepath.Join(dir, "folders.json")); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(d, "a"), []byte("two"), 0o600)
	again := make(chan Line)
	go folders(dir, again) // as after a restart
	l := <-again
	if l.Prog != "folder" || l.Act != "changed" || l.done == nil {
		t.Fatalf("%+v", l)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "folders.json"))
	l.done(&State{})
	time.Sleep(300 * time.Millisecond)
	after, _ := os.ReadFile(filepath.Join(dir, "folders.json"))
	if string(before) == string(after) || !json.Valid(after) {
		t.Error("it should be remembered after Watch has it, not sooner")
	}
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestOwnSeal(t *testing.T) {
	key, other := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	b, err := ownSeal(key, []byte("a link"))
	if err != nil || !ownSealed(b) || bytes.Contains(b, []byte("a link")) {
		t.Fatal(err)
	}
	if got, err := ownUnseal(key, b); err != nil || string(got) != "a link" {
		t.Error(err)
	}
	if _, err := ownUnseal(other, b); err == nil {
		t.Error("opens with another key")
	}
	for i := range b {
		c := bytes.Clone(b)
		c[i] ^= 1
		if _, err := ownUnseal(key, c); err == nil {
			t.Fatal("changed at", i)
		}
	}
	if _, err := ownUnseal(key, []byte(sealMark)); err == nil {
		t.Error("empty")
	}
}

func TestReseal(t *testing.T) {
	dir := t.TempDir()
	if backgroundOn(dir) {
		t.Error("on without a file")
	}
	_ = os.MkdirAll(filepath.Join(dir, "background"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "background", "state.json"), []byte(`{"on": true}`), 0o600)
	if !backgroundOn(dir) {
		t.Error("not on")
	}
	h, err := OpenHub(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// What couldn't be opened stays as it is: it may still open once somebody signs in.
	_ = os.WriteFile(h.outletFile(), []byte("locked"), 0o600)
	h.loadOutlets()
	h.reseal(true)
	if b, _ := os.ReadFile(h.outletFile()); string(b) != "locked" || h.outletBad == "" {
		t.Error("written over")
	}
}

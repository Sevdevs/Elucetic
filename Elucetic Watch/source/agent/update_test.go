package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"elucetic-watch/update"
)

func TestApplyUpdate(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	wasKey, wasVersion := update.Key, version
	update.Key, version = base64.StdEncoding.EncodeToString(pub), "0.19.0"
	defer func() { update.Key, version = wasKey, wasVersion }()

	dir := t.TempDir()
	from, exe, state := filepath.Join(dir, "update"), filepath.Join(dir, "agent.exe"), filepath.Join(dir, "state.json")
	put := func(p, s string) {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ready := func(v, agent, sent string, k ed25519.PrivateKey) {
		l := update.List(v, map[string][]byte{arch: []byte(agent)})
		put(filepath.Join(from, update.ListFile), string(l))
		put(filepath.Join(from, update.ListFile+".sig"), base64.StdEncoding.EncodeToString(ed25519.Sign(k, l)))
		put(filepath.Join(from, "agent"), sent)
	}
	var starts, stops int
	works := true
	s := swap{from: from, exe: exe, state: state, patience: 1500 * time.Millisecond,
		stop: func() error { stops++; return nil },
		start: func() error {
			starts++
			if b, _ := os.ReadFile(exe); works && string(b) != "" {
				put(state, "x")
				_ = os.Chtimes(state, time.Now().Add(time.Second), time.Now().Add(time.Second))
			}
			return nil
		}}
	is := func(what, want string, refused bool) {
		t.Helper()
		b, _ := os.ReadFile(exe)
		if string(b) != want {
			t.Errorf("%s: %q runs now", what, b)
		}
		if refused && (starts != 0 || stops != 0) {
			t.Error(what, ": the agent was disturbed")
		}
		if _, err := os.Stat(exe + ".next"); err == nil {
			t.Error(what, ": something is left behind")
		}
		starts, stops = 0, 0
	}
	put(exe, "old")
	if r := s.apply(); r.OK {
		t.Error("nothing was there")
	}
	is("nothing", "old", true)
	for name, f := range map[string]func(){
		"another key":  func() { ready("0.20.0", "new", "new", other) },
		"other bytes":  func() { ready("0.20.0", "new", "evil", key) },
		"the same one": func() { ready("0.19.0", "new", "new", key) },
		"an older one": func() { ready("0.18.9", "new", "new", key) },
	} {
		f()
		if r := s.apply(); r.OK || r.Error == "" {
			t.Error(name, r)
		}
		is(name, "old", true)
	}
	ready("0.20.0", "new", "new", key)
	link := filepath.Join(from, "agent")
	put(filepath.Join(dir, "elsewhere"), "new")
	_ = os.Remove(link)
	if os.Symlink(filepath.Join(dir, "elsewhere"), link) == nil {
		if r := s.apply(); r.OK {
			t.Error("follows a link")
		}
		is("a link", "old", true)
		_ = os.Remove(link)
	}

	works = false // it starts, but Watch never hears of it
	ready("0.20.0", "new", "new", key)
	if r := s.apply(); r.OK || r.Version != "0.20.0" {
		t.Error(r)
	}
	is("doesn't get through", "old", false)
	works = true
	start := s.start
	s.start = func() error {
		if b, _ := os.ReadFile(exe); string(b) == "new" {
			return errors.New("no")
		}
		return start()
	}
	if r := s.apply(); r.OK {
		t.Error(r)
	}
	is("doesn't start", "old", false)
	s.start = start
	if r := s.apply(); !r.OK || r.Version != "0.20.0" || r.Error != "" {
		t.Error(r)
	}
	is("works", "new", false)
}

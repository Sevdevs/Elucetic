package main

import (
	"strings"
	"testing"
	"time"
)

func TestOneDeviceGoesFirst(t *testing.T) {
	testList = func() ([]byte, []byte, string, error) { return nil, nil, "0.19.0", nil }
	defer func() { testList = nil }()
	h := hub(t)
	now := time.Now()
	for _, id := range []string{"a", "b", "c", "lin", "old"} {
		h.devs[id] = &Device{ID: id, Name: strings.ToUpper(id), Kind: "agent", Last: now}
	}
	const win = "windows-amd64"
	ask := func(id, v, arch string, can bool) string {
		return h.updateFor(id, &AgentSays{Version: v, Arch: arch, Can: can}, now)
	}
	tell := func() {
		for _, id := range []string{"a", "b", "c"} {
			if got := ask(id, "0.18.9", win, true); got != "" {
				t.Fatal("nobody asked", id, got)
			}
		}
	}
	tell()
	ask("lin", "0.18.9", "linux-amd64", true)
	ask("old", "0.18.0", win, false)
	if n, err := h.WantUpdate("all", now); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if ask("b", "0.18.9", win, true) != "" || ask("c", "0.18.9", win, true) != "" || ask("a", "0.18.9", win, true) != "0.19.0" || ask("lin", "0.18.9", "linux-amd64", true) != "0.19.0" || ask("old", "0.18.0", win, false) != "" {
		t.Error("the first of each kind goes, and nobody else")
	}
	if ask("a", "0.19.0", win, true) != "" || h.devs["a"].Agent.Want != "" {
		t.Error("it has it already")
	}
	if ask("b", "0.18.9", win, true) != "0.19.0" || ask("c", "0.18.9", win, true) != "0.19.0" {
		t.Error("the others follow")
	}

	// Another round, in which the first one fails: nobody else gets it.
	for _, id := range []string{"a", "b", "c"} {
		h.devs[id].Agent = nil
	}
	tell()
	if n, _ := h.WantUpdate("all", now); n != 4 {
		t.Fatal(n)
	}
	bad := &AgentSays{Version: "0.18.9", Arch: win, Can: true}
	bad.Result = &struct {
		Version string    `json:"version"`
		OK      bool      `json:"ok"`
		Error   string    `json:"error"`
		At      time.Time `json:"at"`
	}{"0.19.0", false, "it didn't start", now}
	if got := h.updateFor("a", bad, now); got != "" || h.devs["a"].Agent.Error != "it didn't start" {
		t.Error(got, h.devs["a"].Agent)
	}
	if ask("b", "0.18.9", win, true) != "" || !strings.Contains(h.devs["b"].Agent.Error, "wrong on A") || ask("lin", "0.18.9", "linux-amd64", true) == "" {
		t.Error("it went on", h.devs["b"].Agent)
	}
	// Asked again, the old result doesn't count a second time.
	if n, err := h.WantUpdate("a", now); n != 1 || err != nil || h.updateFor("a", bad, now) != "0.19.0" {
		t.Error("can't be tried again", n, err)
	}
	// One that is off doesn't hold up the rest.
	_, _ = h.WantUpdate("b", now)
	h.devs["a"].Last = now.Add(-time.Hour)
	if ask("b", "0.18.9", win, true) != "0.19.0" {
		t.Error("waits for a device that is off")
	}
	if _, err := h.WantUpdate("old", now); err == nil {
		t.Error("an agent without the part for it")
	}
	if h.updateFor("nobody", bad, now) != "" || h.updateFor("a", nil, now) != "" {
		t.Error("nobody")
	}
}

func TestUnsignedIsNotOffered(t *testing.T) {
	h := hub(t)
	if _, _, v, err := h.agentList(); err == nil && v == "" {
		t.Error("no version and no error")
	} else if err != nil {
		if o := h.agentOffer(); o["version"] != "" || o["why"] == "" {
			t.Error(o)
		}
		if _, err := h.WantUpdate("all", time.Now()); err == nil {
			t.Error("asks for an update that isn't signed")
		}
	}
}

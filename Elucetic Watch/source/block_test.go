package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func guessing(dev string, ip string) []Event {
	var es []Event
	for i := range 30 {
		es = append(es, parseAgent(AgentLine{T: time.Now(), Prog: "sshd", UID: "0", Msg: fmt.Sprintf("Failed password for root from %s port %d ssh2", ip, 40000+i)}, time.Now()))
	}
	return es
}

func blockHub(t *testing.T, on bool) *Hub {
	h := testHub(t)
	h.devs["a"], h.devs["b"] = &Device{ID: "a", Name: "web", Kind: "agent", IP: "198.51.100.1"}, &Device{ID: "b", Name: "db", Kind: "agent"}
	h.devs["s"] = &Device{ID: "s", Name: "switch", Kind: "syslog", IP: "10.0.0.2"}
	h.set.Block = BlockSet{On: on, Minutes: 60}
	return h
}

func ipsOf(h *Hub, dev string) string {
	var s []string
	for _, e := range h.blocksFor(dev, time.Now()) {
		s = append(s, e.IP)
	}
	return strings.Join(s, " ")
}

func TestBlocksTheAttacker(t *testing.T) {
	h := blockHub(t, false)
	h.Ingest("a", guessing("a", "203.0.113.9"))
	if ipsOf(h, "a") != "" {
		t.Error("it blocked though it is off")
	}
	h = blockHub(t, true)
	h.Ingest("a", guessing("a", "203.0.113.9"))
	if ipsOf(h, "a") != "203.0.113.9" || ipsOf(h, "b") != "" {
		t.Errorf("%q %q", ipsOf(h, "a"), ipsOf(h, "b"))
	}
	if !strings.Contains(h.alerts[0].Note, "was blocked") {
		t.Error("the alert doesn't say so")
	}
	// It is kept over a restart, and ends by itself.
	h.dirty = true
	h.Save()
	h2, err := OpenHub(h.dir)
	if err != nil || ipsOf(h2, "a") != "203.0.113.9" {
		t.Error("gone after a restart", err)
	}
	if n := len(h.blocksFor("a", time.Now().Add(61*time.Minute))); n != 0 {
		t.Error("it doesn't end")
	}
	if err := h.Unblock("203.0.113.9", "a", "Ann"); err != nil || ipsOf(h, "a") != "" {
		t.Error("can't be let in again", err)
	}
	h = blockHub(t, true)
	h.set.Block.All = true
	h.Ingest("a", guessing("a", "203.0.113.9"))
	if ipsOf(h, "b") != "203.0.113.9" {
		t.Error("not everywhere")
	}
}

func TestNeverBlocks(t *testing.T) {
	for _, c := range []struct{ name, dev, ip string }{
		{"an address inside", "a", "192.168.1.50"}, {"another device of ours", "a", "198.51.100.1"}, {"one on the list", "a", "203.0.113.77"}, {"faked by syslog", "s", "203.0.113.9"}, {"itself", "a", "127.0.0.1"},
	} {
		h := blockHub(t, true)
		h.set.Block.Never = []string{"203.0.113.64/26"}
		h.Ingest(c.dev, guessing(c.dev, c.ip))
		if ipsOf(h, "a")+ipsOf(h, "s")+ipsOf(h, "b") != "" {
			t.Error("it blocked", c.name)
		}
		if len(h.alerts) == 0 {
			t.Error("no alert about", c.name)
		}
	}
	h := blockHub(t, true)
	h.mapped.lan.Gateway = netip.MustParseAddr("203.0.113.1")
	h.set.Block.Inside = true
	h.Ingest("a", append(guessing("a", "203.0.113.1"), guessing("a", "192.168.1.50")...))
	if ipsOf(h, "a") != "192.168.1.50" {
		t.Errorf("%q", ipsOf(h, "a"))
	}
	for _, bad := range []map[string]string{{"minutes": "0"}, {"minutes": "x"}, {"minutes": "60", "never": "hello"}, {"minutes": "99999999"}} {
		if h.SetBlocking(bad) == nil {
			t.Error(bad)
		}
	}
	if err := h.SetBlocking(map[string]string{"minutes": "60", "never": "1.2.3.4, 10.0.0.0/8", "on": "yes"}); err != nil || len(h.set.Block.Never) != 2 {
		t.Error(err)
	}
}

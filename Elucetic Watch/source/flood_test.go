package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// However much some devices send, there is room for the others.
func TestFloodLeavesRoom(t *testing.T) {
	s := &Store{used: map[string]int64{}}
	send := func(dev string, n int64) (kept int64) {
		for range n {
			if s.room(dev) {
				s.size, s.used[dev], kept = s.size+1<<20, s.used[dev]+1<<20, kept+1
			}
		}
		return
	}
	if k := send("bad", 5000); k < 400 || k > 600 {
		t.Error("one device keeps", k)
	}
	for i := range 50 {
		send(fmt.Sprint("bad", i), 5000)
	}
	if send("quiet", 5) != 5 {
		t.Error("a quiet device is kept out by noisy ones")
	}
}

func TestFloodIsAnAlert(t *testing.T) {
	h, _ := OpenHub(t.TempDir())
	h.devs["d"] = &Device{ID: "d", Name: "Printer", Kind: "agent"}
	h.Ingest("d", []Event{{T: time.Now(), Src: "x", Kind: kOther, Msg: "one", F: map[string]string{}}})
	h.store.mu.Lock()
	h.store.used["d"] = dayMaxMB << 20
	h.store.mu.Unlock()
	h.Ingest("d", []Event{{T: time.Now(), Src: "x", Kind: kOther, Msg: "two", F: map[string]string{}}})
	if a := open(h)["flood"]; a == nil || a.Sev < sevHigh {
		t.Error("nobody is told")
	}
}

// Thousands of made-up alerts from one device never push out a real one from another.
func TestManyAlertsKeepTheRealOne(t *testing.T) {
	h, _ := OpenHub(t.TempDir())
	h.devs["good"], h.devs["bad"] = &Device{ID: "good", Name: "Server"}, &Device{ID: "bad", Name: "Hacked"}
	h.mu.Lock()
	defer h.mu.Unlock()
	r := ruleByID("new-user")
	h.raise(r, &Hit{Key: "real", Title: "The real one"}, &Event{T: time.Now(), Dev: "good"})
	for i := range 3000 {
		h.raise(r, &Hit{Key: fmt.Sprint(i), Title: fmt.Sprint("Made up ", i)}, &Event{T: time.Now(), Dev: "bad"})
	}
	if n := len(h.alerts); n > mostAlike+2 {
		t.Error("the list is", n, "long")
	}
	last := h.alerts[len(h.alerts)-1]
	if !strings.Contains(last.Title, "many more") || last.Count < 2500 {
		t.Error(last.Title, last.Count)
	}
	for i := range mostAlerts + 500 { // even if every rule is tried
		h.alerts = append(h.alerts, &Alert{ID: fmt.Sprint(i), Dev: "bad", Sev: sevMedium, Status: "open"})
		if len(h.alerts) > mostAlerts {
			h.forgetOne()
		}
	}
	if h.alerts[0].Title != "The real one" {
		t.Error("the real one is gone")
	}
}

func TestPeopleCantKeepRulesWaiting(t *testing.T) {
	h, _ := OpenHub(t.TempDir())
	for range cap(h.asking) {
		h.asking <- struct{}{}
	}
	done := make(chan error, 1)
	go func() { _, err := h.query(ruleTime, "print 1", time.Time{}, 1); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a rule waits for people's searches")
	}
	ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	for range 2 {
		if _, err := h.askFor(ctx, "j"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.askFor(ctx, "j"); err == nil {
		t.Error("one person takes every place")
	}
	if _, err := h.askFor(context.Background(), "s"); err != nil {
		t.Error("another person has to wait for them", err)
	}
}

func TestOneAddressCantTakeAllConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f := &fair{Listener: l, each: 3, all: 100}
	in := make(chan net.Conn, 20)
	go func() {
		for {
			c, err := f.Accept()
			if err != nil {
				return
			}
			in <- c
		}
	}()
	dial := func() {
		if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
			t.Cleanup(func() { _ = c.Close() })
		}
	}
	for range 10 {
		dial()
	}
	time.Sleep(300 * time.Millisecond)
	if len(in) != 3 {
		t.Fatal("got", len(in))
	}
	c := <-in
	_ = c.Close()
	_ = c.Close() // twice counts once
	dial()
	time.Sleep(200 * time.Millisecond)
	if len(in) != 3 || f.total != 3 {
		t.Error("a freed place isn't given again", len(in), f.total)
	}
}

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"elucetic-watch/outlet"
)

func TestMessagesAreCollected(t *testing.T) {
	var mu sync.Mutex
	var got []outlet.Message
	var fail error
	was := sendOut
	sendOut = func(_ context.Context, _ string, _ map[string]string, m outlet.Message) error {
		mu.Lock()
		defer mu.Unlock()
		if fail != nil {
			return fail
		}
		got = append(got, m)
		return nil
	}
	defer func() { sendOut = was }()
	count := func(n int) {
		t.Helper()
		for range 100 {
			mu.Lock()
			l := len(got)
			mu.Unlock()
			if l >= n {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		if len(got) != n {
			t.Fatalf("%d messages, want %d", len(got), n)
		}
	}
	h := hub(t)
	h.devs["x"].Name = "Server"
	link := map[string]string{"url": "https://discord.com/api/webhooks/1/SECRET"}
	fail = errors.New("no")
	if h.AddOutlet("discord", "", 3, link) == nil || len(h.outlets) != 0 {
		t.Error("kept although it doesn't work")
	}
	mu.Lock()
	fail = nil
	mu.Unlock()
	if err := h.AddOutlet("discord", "Team", 3, link); err != nil {
		t.Fatal(err)
	}
	count(1)
	now := time.Now()
	alert := func(sev int, title string, at time.Time) {
		h.sendFor(&Alert{Dev: "x", Title: title, Sev: sev, Status: "open", Last: at}, 0, now)
	}
	alert(2, "too mild", now)
	alert(4, "yesterday's", now.Add(-5*time.Hour))
	h.sendOutlets(now.Add(time.Minute))
	count(1)
	alert(3, "one", now)
	alert(4, "two", now)
	h.sendOutlets(now.Add(time.Second)) // an attack has only begun
	count(1)
	h.sendOutlets(now.Add(11 * time.Second))
	count(2)
	if m := got[1]; m.Head != "2 alerts on Server, the worst is critical" || m.Lines[0].Title != "two" {
		t.Error(m)
	}
	for range 30 {
		alert(3, "more", now)
	}
	h.sendOutlets(now.Add(2 * time.Minute))
	count(2)
	mu.Lock()
	fail = errors.New("it is down")
	mu.Unlock()
	h.sendOutlets(now.Add(12 * time.Minute))
	time.Sleep(50 * time.Millisecond)
	h.mu.Lock()
	o := h.outlets[0]
	if o.err != "it is down" || len(o.wait) != 30 || !o.retry.After(time.Now()) {
		t.Error("lost after a failure", o.err, len(o.wait))
	}
	h.mu.Unlock()
	mu.Lock()
	fail = nil
	mu.Unlock()
	h.sendOutlets(now.Add(40 * time.Minute))
	count(3)
	if m := got[2]; len(m.Lines) != 10 || m.More != 20 {
		t.Error(len(m.Lines), m.More)
	}
	// It got worse: that is news. The same severity again is not.
	h.sendFor(&Alert{Dev: "x", Title: "w", Sev: 4, Status: "open", Last: now}, 3, now)
	h.sendFor(&Alert{Dev: "x", Title: "w", Sev: 3, Status: "open", Last: now}, 2, now)
	h.sendFor(&Alert{Dev: "x", Title: "w", Sev: 4, Status: "closed", Last: now}, 0, now)
	if len(h.outlets[0].wait) != 1 {
		t.Error(len(h.outlets[0].wait))
	}
	h.mu.Lock()
	page := h.outletsFor()
	h.mu.Unlock()
	if s := strings.ToUpper(strings.Join(strings.Fields(sprint(page)), " ")); strings.Contains(s, "SECRET") {
		t.Error("the page gets the link")
	}
	if _, err := os.Stat(h.outletFile()); err != nil {
		t.Error(err)
	}
	h.outlets = nil
	if h.loadOutlets(); len(h.outlets) != 1 || h.outlets[0].Name != "Team" {
		t.Error("not kept")
	}
	if h.DropOutlet(h.outlets[0].ID) != nil || h.DropOutlet("x") == nil || len(h.outlets) != 0 {
		t.Error("drop")
	}
}

func sprint(v any) string { return fmt.Sprint(v) }

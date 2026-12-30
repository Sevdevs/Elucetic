package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func team(t *testing.T, b *Book, current string) {
	t.Helper()
	if b.homeDir == "" {
		b.homeDir = t.TempDir()
	}
	raw, _ := json.Marshal(Team{Current: current, People: []Person{{"j", "Jo", "junior"}, {"k", "Kim", "junior"}, {"s", "Sam", "senior"}, {"m", "Mia", "manager"}}})
	must(t, os.WriteFile(filepath.Join(b.homeDir, "people.json"), raw, 0o600))
}

func arrives(t *testing.T, b *Book, id, title, device, owner string, sev int) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(b.dir, "inbox", "watch-"+id+".json"), []byte(fmt.Sprintf(`{"device":%q,"owner":%q,"by":"Sam","rule":{"what":"w","do":"d"},"alert":{"id":%q,"rule":"break-in","title":%q,"sev":%d,"first":%q,
	 "events":[{"t":"2026-12-20T10:00:00Z","src":"sshd","ip":"203.0.113.%d","msg":"m"}]}}`, device, owner, id, title, sev, time.Now().Add(-time.Hour).Format(time.RFC3339), sev)), 0o600))
	b.Inbox()
}

func only(t *testing.T, b *Book) *Incident {
	t.Helper()
	if len(b.Incidents) != 1 {
		t.Fatalf("%d incidents", len(b.Incidents))
	}
	for _, i := range b.Incidents {
		return i
	}
	return nil
}

func TestAlertsOfOneDeviceJoin(t *testing.T) {
	b := book(t)
	arrives(t, b, "a1", "Guessing", "Web", "", 2)
	arrives(t, b, "a2", "Got in", "Web", "", 4)
	arrives(t, b, "a2", "Got in", "Web", "", 4) // sent twice
	i := only(t, b)
	if len(i.Links) != 2 || i.Sev != 4 || len(i.Clues) != 2 || i.stage() != "new" || i.Lead != "" || i.Intact() != 0 {
		t.Fatalf("%+v", i)
	}
	if i.Title != "Got in" {
		t.Error("the worst alert names the incident, not", i.Title)
	}
	must(t, b.Set(i.ID, "title", "My name for it"))
	must(t, b.Set(i.ID, "sev", "1"))
	arrives(t, b, "a9", "Something else", "Web", "", 3)
	if x := only(t, b); x.Title != "My name for it" || x.Sev != 3 {
		t.Error("a name a person gave must stay", x.Title)
	}
	if es, _ := os.ReadDir(filepath.Join(b.dir, "inbox")); len(es) != 0 {
		t.Error("the inbox isn't empty")
	}
	arrives(t, b, "a3", "Other", "Mail", "Sam", 1)
	if len(b.Incidents) != 2 {
		t.Error("another device is another incident")
	}
	if l, need := b.line(); l != "2 open incidents" || !need {
		t.Error(l, need)
	}
	must(t, b.Set(i.ID, "cause", "x"))
	must(t, b.Status(i.ID, "closed"))
	arrives(t, b, "a4", "Again", "Web", "", 2)
	if len(b.Incidents) != 3 {
		t.Error("a closed incident takes no new alerts")
	}
}

func TestWhoMayDoWhat(t *testing.T) {
	b := book(t)
	arrives(t, b, "a1", "Got in", "Web", "", 4)
	id := only(t, b).ID
	at := func() *Incident { return b.Incidents[id] }
	team(t, b, "j")
	no := func(err error, has string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), has) {
			t.Errorf("got %v, want %q", err, has)
		}
	}
	no(b.Assign(id, "s"), "can't give work")
	must(t, b.Assign(id, "j"))
	if i := at(); i.Lead != "Jo" || i.stage() != "active" || i.Taken.IsZero() {
		t.Fatalf("%+v", i)
	}
	team(t, b, "k")
	no(b.Assign(id, "k"), "Jo has this one")
	no(b.Assign(id, ""), "can't give work")
	team(t, b, "j")
	must(t, b.Set(id, "cause", "weak password"))
	no(b.Status(id, "closed"), "Ask a senior analyst")
	must(t, b.SetStage(id, "waiting"))
	must(t, b.Assign(id, ""))
	if at().stage() != "new" {
		t.Error(at().stage())
	}
	team(t, b, "m")
	must(t, b.Assign(id, "s"))
	team(t, b, "s")
	no(b.Set(id, "outcome", "maybe"), "how it turned out")
	must(t, b.Set(id, "outcome", "real"))
	must(t, b.Status(id, "closed"))
	i := at()
	if last := i.Timeline[len(i.Timeline)-1]; last.Who != "Sam" || last.Text != "Incident closed. Outcome: a real attack" || i.Intact() != 0 {
		t.Errorf("%+v", last)
	}
	no(b.Assign(id, "j"), "closed")
}

func TestClock(t *testing.T) {
	b := book(t)
	arrives(t, b, "a1", "Got in", "Web", "", 4)
	i := only(t, b)
	if at, what := b.due(i); what != "take" || at.Sub(i.Came) != 15*time.Minute {
		t.Error(at, what)
	}
	must(t, b.SetStage(i.ID, "active"))
	i = only(t, b)
	if at, what := b.due(i); what != "fix" || at.Sub(i.Came) != 4*time.Hour {
		t.Error(at, what)
	}
	q := map[string]string{"take1": "10", "fix1": "20", "take2": "10", "fix2": "20", "take3": "10", "fix3": "20", "take4": "5", "fix4": "60"}
	must(t, b.SetTargets(q))
	c, err := OpenBook(b.dir)
	must(t, err)
	if at, _ := c.due(only(t, c)); at.Sub(i.Came) != time.Hour {
		t.Error("targets were not kept")
	}
	q["take4"] = "90"
	if b.SetTargets(q) == nil {
		t.Error("taking can't be slower than solving")
	}
}

func TestLinks(t *testing.T) {
	b := book(t)
	i, err := b.New("A", "other", "", 2)
	must(t, err)
	good := Link{App: "forensics", Kind: "case", Title: "Laptop", URL: "http://127.0.0.1:8770/#cases/1"}
	must(t, b.AddLink(i.ID, good))
	if b.AddLink(i.ID, good) == nil {
		t.Error("twice")
	}
	for _, u := range []string{"http://evil.example/", "http://127.0.0.1:8795/", "javascript:alert(1)", "https://127.0.0.1:8770/", "http://127.0.0.1:8770@evil.example/", "http://127.0.0.1:8770.evil.example/"} {
		if b.AddLink(i.ID, Link{App: "forensics", Title: "x", URL: u}) == nil {
			t.Error("accepted", u)
		}
	}
	must(t, b.DropLink(i.ID, good.URL))
	if x := only(t, b); len(x.Links) != 0 || x.Intact() != 0 {
		t.Error(x.Links)
	}
}

// Incidents from before there was a queue still work.
func TestOldIncident(t *testing.T) {
	b := book(t)
	i, _ := b.New("A", "other", "", 4)
	p := filepath.Join(b.dir, "incidents", i.ID+".json")
	raw, _ := os.ReadFile(p)
	var m map[string]any
	must(t, json.Unmarshal(raw, &m))
	for _, k := range []string{"stage", "came", "taken", "links"} {
		delete(m, k)
	}
	raw, _ = json.Marshal(m)
	must(t, os.WriteFile(p, raw, 0o600))
	c, err := OpenBook(b.dir)
	must(t, err)
	x := only(t, c)
	if at, what := c.due(x); x.stage() != "active" || what != "fix" || !at.Equal(x.Found.Add(4*time.Hour)) || x.Intact() != 0 {
		t.Error(x.stage(), at, what)
	}
}

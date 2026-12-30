package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func book(t *testing.T) *Book {
	t.Helper()
	b, err := OpenBook(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b.Me = "Thandi"
	return b
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The data files are meant to be extended by others: catch mistakes in them.
func TestDataFiles(t *testing.T) {
	b := book(t)
	for _, p := range b.Play.Types {
		for ph, steps := range p.Steps {
			if !strings.Contains(strings.Join(phases, " "), ph) || len(steps) == 0 {
				t.Errorf("%s: phase %q", p.ID, ph)
			}
			for _, s := range steps {
				if s.Do == "" || s.Why == "" {
					t.Errorf("%s: a step without a reason: %+v", p.ID, s)
				}
			}
		}
	}
	for _, p := range b.Play.Practice {
		if b.typeName(p.Type) == "" || p.Sev < 1 || p.Sev > 4 || p.Hint == "" {
			t.Errorf("practice %s", p.ID)
		}
	}
	ids := map[string]bool{}
	for _, c := range b.Countries {
		if ids[c.ID] || len(c.ID) != 2 || !strings.HasPrefix(c.Link, "https://") || c.Limit == "" || c.People == "" || c.How == "" || c.Checked == "" {
			t.Errorf("country %+v", c)
		}
		ids[c.ID] = true
	}
	for r, typ := range ruleTypes {
		if b.typeName(typ) == "" {
			t.Errorf("rule %s leads to %s", r, typ)
		}
	}
}

func TestWholeIncident(t *testing.T) {
	b := book(t)
	must(t, b.Settings("Thandi", "ZA"))
	i, err := b.New("Mailbox", "phishing", "x", 2)
	must(t, err)
	id := i.ID
	must(t, b.Set(id, "personal", "yes"))
	must(t, b.Set(id, "countries", "ZA,GB,nonsense"))
	i = b.Incidents[id]
	law := 0
	for _, k := range i.Tasks {
		if k.Law != "" {
			law++
		}
	}
	if law != 4 || len(i.Countries) != 2 {
		t.Fatalf("%d reporting steps for %v", law, i.Countries)
	}
	must(t, b.Set(id, "countries", "ZA"))
	must(t, b.Set(id, "sev", "4"))
	for _, k := range b.Incidents[id].Tasks {
		if k.Phase == "contain" && k.Law == "" {
			must(t, b.SetTask(id, k.ID, "done"))
		}
	}
	if b.Incidents[id].Contained.IsZero() {
		t.Fatal("contained was not noticed")
	}
	if b.Status(id, "closed") == nil {
		t.Fatal("closed without a cause")
	}
	must(t, b.Set(id, "cause", "No two-step login"))
	if err := b.Status(id, "closed"); err == nil || !strings.Contains(err.Error(), "reporting") {
		t.Fatal("closed with a legal step open", err)
	}
	for _, k := range b.Incidents[id].Tasks {
		if k.Law != "" {
			must(t, b.SetTask(id, k.ID, "skipped"))
		}
	}
	must(t, b.Status(id, "closed"))
	if b.Set(id, "title", "x") == nil {
		t.Fatal("changed a closed incident")
	}
	must(t, b.Note(id, "Found out later", "yesterday"))
	if b.Delete(id) == nil {
		t.Fatal("deleted a real incident")
	}
	// Changing the kind keeps what was done.
	must(t, b.Status(id, "open"))
	must(t, b.Set(id, "type", "break-in"))
	done := 0
	for _, k := range b.Incidents[id].Tasks {
		if k.State == "done" {
			done++
		}
	}
	if done == 0 {
		t.Fatal("work was lost when the kind changed")
	}
	// It all comes back after a restart, and nothing was altered.
	c, err := OpenBook(b.dir)
	must(t, err)
	if g := c.Incidents[id]; g == nil || g.Intact() != 0 || len(g.Timeline) != len(b.Incidents[id].Timeline) {
		t.Fatal("not the same after a restart")
	}
	if j, _ := c.New("Next", "other", "", 1); j.ID == id {
		t.Fatal("a number was used twice")
	}
}

func TestTamperingShows(t *testing.T) {
	b := book(t)
	i, _ := b.New("A", "other", "", 1)
	for _, n := range []string{"one", "two", "three"} {
		must(t, b.Note(i.ID, n, ""))
	}
	p := filepath.Join(b.dir, "incidents", i.ID+".json")
	raw, _ := os.ReadFile(p)
	for name, edit := range map[string]func(*Incident){
		"text":    func(i *Incident) { i.Timeline[2].Text = "TWO" },
		"removed": func(i *Incident) { i.Timeline = append(i.Timeline[:1], i.Timeline[2:]...) },
		"who":     func(i *Incident) { i.Timeline[1].Who = "Bob" },
	} {
		var x Incident
		must(t, json.Unmarshal(raw, &x))
		if x.Intact() != 0 {
			t.Fatal("a good file is called bad")
		}
		if edit(&x); x.Intact() == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}
	must(t, os.WriteFile(p, raw[:40], 0o600)) // a damaged file is kept aside, and its number isn't used again
	c, err := OpenBook(b.dir)
	must(t, err)
	if j, _ := c.New("B", "other", "", 1); len(c.Broken) != 1 || j.ID == i.ID {
		t.Fatal(c.Broken, j.ID)
	}
}

func TestFromWatch(t *testing.T) {
	b := book(t)
	f := filepath.Join(b.dir, "inbox", "watch-abc.json")
	must(t, os.WriteFile(f, []byte(`{"from":"Elucetic Watch","device":"Web","address":"10.0.0.2","practice":true,"rule":{"name":"n","what":"Someone got in.","do":"Ask."},
	 "alert":{"rule":"break-in","title":"root logged in","sev":4,"first":"2026-12-20T10:00:00Z","events":[{"t":"2026-12-20T10:00:00Z","src":"sshd","ip":"203.0.113.7","msg":"Accepted"},{"t":"2026-12-20T10:00:01Z","src":"sshd","ip":"203.0.113.7","msg":"x"}]}}`), 0o600))
	must(t, os.WriteFile(filepath.Join(b.dir, "inbox", "watch-bad.json"), []byte("{"), 0o600))
	b.Inbox()
	b.Inbox()
	if len(b.Incidents) != 1 {
		t.Fatal(len(b.Incidents))
	}
	for _, i := range b.Incidents {
		if i.Type != "break-in" || i.Sev != 4 || !i.Practice || len(i.Clues) != 1 || len(i.Timeline) != 3 || i.Found.Day() != 20 || i.Intact() != 0 {
			t.Fatalf("%+v", i)
		}
		must(t, b.Delete(i.ID))
	}
	if _, err := os.Stat(f); err == nil {
		t.Fatal("the file is still there")
	}
}

func TestClues(t *testing.T) {
	for v, k := range map[string]string{"203.0.113.5": "Address", "fe80::1": "Address", "evil.example": "Domain", "http://evil.example/a": "Link", "a@b.co": "Email",
		"d41d8cd98f00b204e9800998ecf8427e": "File hash", "RECEPTION-PC": "Other"} {
		if g := clueKind(v); g != k {
			t.Errorf("%s: %s", v, g)
		}
	}
}

func TestPageIsGuarded(t *testing.T) {
	a := &App{b: book(t), token: "tok"}
	for _, c := range []struct {
		host, path, token, site string
		want                    int
	}{{"127.0.0.1:8775", "/api/state", "tok", "same-origin", 200}, {"127.0.0.1:8775", "/api/state", "", "", 403}, {"127.0.0.1:8775", "/api/state", "tok", "cross-site", 403},
		{"evil.example:8775", "/", "", "", 403}, {"127.0.0.1:8775", "/healthz", "", "", 200}} {
		r := httptest.NewRequest("GET", "http://"+c.host+c.path, nil)
		r.Header.Set("X-Token", c.token)
		r.Header.Set("Sec-Fetch-Site", c.site)
		w := httptest.NewRecorder()
		if a.Server().ServeHTTP(w, r); w.Code != c.want {
			t.Errorf("%+v: %d", c, w.Code)
		}
	}
}

// The Overview's summary and the search are for the control centre, never for a page.
func TestBriefIsNotForPages(t *testing.T) {
	b := book(t)
	a := &App{b: b, token: "tok"}
	b.Incidents["INC-2026-900"] = &Incident{ID: "INC-2026-900", Title: "Strange login", Status: "open", Sev: 3, Came: time.Now(), Tasks: []Task{{State: "done"}, {State: "open"}}}
	for path, want := range map[string]string{"/brief": `"done":1,"all":2`, "/brief?q=strange": `#incident=INC-2026-900`} {
		for _, site := range []string{"", "same-origin", "cross-site"} {
			r := httptest.NewRequest("GET", "http://127.0.0.1:8775"+path, nil)
			if site != "" {
				r.Header.Set("Sec-Fetch-Site", site)
			}
			w := httptest.NewRecorder()
			a.Server().ServeHTTP(w, r)
			if ok := w.Code == 200 && strings.Contains(w.Body.String(), want); ok != (site == "") {
				t.Errorf("%s from %q: %d %s", path, site, w.Code, w.Body)
			}
		}
	}
}

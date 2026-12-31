package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A page that somebody left open isn't enough to change who can do what.
func TestPasswordAgain(t *testing.T) {
	dir := t.TempDir()
	team := Team{Current: "me", People: []Person{{"me", "Heinz", "admin"}, {"j", "Sipho", "junior"}}}
	if err := saveTeam(dir, team); err != nil {
		t.Fatal(err)
	}
	ag := NewAgent(App{ID: "home", dir: dir}, nil, Ops{})
	ag.settingsPath, ag.acc = dir+"/settings.json", OpenAccounts(dir)
	ag.acc.rounds = 1
	now := time.Now()
	ag.acc.now = func() time.Time { return now }
	c, err := ag.acc.TurnOn(team.People[0], "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	try := func(path string) string {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: c})
		w := httptest.NewRecorder()
		if ag.allowed(w, r) {
			return ""
		}
		return w.Body.String()
	}
	for p := range sureOnly {
		if s := try(p); s != "" {
			t.Error("asked right after signing in", p, s)
		}
	}
	now = now.Add(sureFor + time.Second)
	for p := range sureOnly {
		if !strings.Contains(try(p), `"again":true`) {
			t.Error("not asked", p)
		}
	}
	if try("/api/state") != "" {
		t.Error("asked for looking")
	}
	if ag.acc.MakeSure(team.People[0], "wrong", c) == nil || ag.acc.Sure(c) {
		t.Error("a wrong password will do")
	}
	if err := ag.acc.MakeSure(team.People[0], "correct horse battery", c); err != nil || try("/api/people") != "" {
		t.Error(err)
	}
}

// Guessing from another computer must not lock out the person at this PC.
func TestGuessingElsewhereDoesntLockMeOut(t *testing.T) {
	a := OpenAccounts(t.TempDir())
	a.rounds = 1
	team := Team{Current: "me", People: []Person{{"me", "Heinz", "admin"}}}
	if _, err := a.TurnOn(team.People[0], "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		_, _, _ = a.SignInFrom(team, "192.168.0.66", "heinz", "guess", "", "")
	}
	if _, _, err := a.SignInFrom(team, "192.168.0.66", "Heinz", "correct horse battery", "", ""); err == nil {
		t.Error("the guesser isn't slowed down")
	}
	if _, _, err := a.SignInFrom(team, "", " Heinz ", "correct horse battery", "", ""); err != nil {
		t.Error("the person at this PC is locked out:", err)
	}
}

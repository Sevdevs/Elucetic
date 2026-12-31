package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every call Home has, tried by everybody who isn't an administrator. A new one that
// nobody thought about is found here, from the source itself.
func TestEveryCallNeedsAnAdministrator(t *testing.T) {
	fs, _ := filepath.Glob("*.go")
	// These answer strangers, or look at the cookie themselves; signin_test.go and others test them.
	open := map[string]bool{"/api/signin": true, "/api/signout": true, "/api/session": true, "/api/active": true, "/api/find": true, "/api/apps": true}
	var calls []string
	for _, f := range fs {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range regexp.MustCompile(`"(/api/[a-z/0-9]*[a-z0-9])"`).FindAllStringSubmatch(string(b), -1) {
			if !open[m[1]] {
				calls = append(calls, m[1])
			}
		}
	}
	slices.Sort(calls)
	calls = slices.Compact(calls)
	if len(calls) < 35 {
		t.Fatal("only found", calls)
	}
	dir := t.TempDir()
	team := Team{Current: "me", People: []Person{{"me", "Heinz", "admin"}, {"s", "Naledi", "senior"}, {"m", "Anna", "manager"}, {"j", "Sipho", "junior"}}}
	if err := saveTeam(dir, team); err != nil {
		t.Fatal(err)
	}
	ag := NewAgent(App{ID: "home", dir: dir}, nil, Ops{})
	ag.settingsPath = filepath.Join(dir, "settings.json")
	ag.acc = OpenAccounts(dir)
	ag.acc.rounds = 1
	if _, err := ag.acc.TurnOn(team.People[0], "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	try := func(id, path string) (bool, int) {
		ag.acc.mu.Lock()
		if ag.acc.people[id] == nil {
			ag.acc.people[id] = &account{}
		}
		c := ag.acc.open(id)
		ag.acc.mu.Unlock()
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: c})
		w := httptest.NewRecorder()
		return ag.allowed(w, r), w.Code
	}
	for _, c := range calls {
		if ok, _ := try("me", c); !ok {
			t.Error("the administrator can't", c)
		}
		for _, id := range []string{"s", "m", "j"} {
			ok, _ := try(id, c)
			want := everyone[c] || collectOnly[c] && id == "s"
			if ok != want {
				t.Errorf("%s: %s gets %v", c, id, ok)
			}
		}
		r := httptest.NewRequest(http.MethodPost, c, nil)
		if ag.allowed(httptest.NewRecorder(), r) {
			t.Error("a stranger may", c)
		}
	}
	if len(everyone) != 8 {
		t.Error("somebody added a call for everyone: is it safe for a junior? Then change this number")
	}
	// A list that can't be read must not turn number "me" into the administrator again.
	team.People[0].Role, team.People[1].Role = "junior", "admin"
	if err := saveTeam(dir, team); err != nil {
		t.Fatal(err)
	}
	if ok, _ := try("me", "/api/stop"); ok {
		t.Error("still an administrator after it was taken away")
	}
	for _, bad := range []string{"{", ""} {
		_ = os.WriteFile(filepath.Join(dir, "people.json"), []byte(bad), 0o600)
		if ok, _ := try("me", "/api/state"); ok {
			t.Error("in with a damaged list")
		}
	}
	_ = os.Remove(filepath.Join(dir, "people.json"))
	if ok, _ := try("me", "/api/stop"); ok {
		t.Error("in without a list")
	}
}

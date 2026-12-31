package main

// The people who work with Elucetic and what their job is, kept in Elucetic
// Home/people.json. Watch and Respond read it: a junior analyst can look and
// investigate, a senior one also changes the rules, a manager hands out work. It
// is a lock only once sign-in is on (accounts.go); until then anybody can choose who
// they are, and Home says so.

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

type Person struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

type Team struct {
	Current string              `json:"current"`
	People  []Person            `json:"people"`
	Access  map[string][]string `json:"access,omitempty"` // the apps each job may open
}

// What each job may open until an administrator chooses otherwise. An administrator may open everything.
var usual = map[string][]string{"junior": {"watch", "respond"}, "senior": {"watch", "respond", "forensics", "offense", "console", "vault", "collect"}, "manager": {"watch", "respond"}}

var allApps = []string{"watch", "respond", "forensics", "offense", "console", "vault", "collect"}

// apps are the ones somebody with this job may open.
func (t Team) apps(role string) []string {
	if role == "admin" {
		return allApps
	}
	if l, ok := t.Access[role]; ok {
		return append([]string{}, l...)
	}
	return append([]string{}, usual[role]...)
}

var (
	personID = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	jobs     = map[string]bool{"admin": true, "senior": true, "junior": true, "manager": true}
)

// check cleans the list up, or says what is wrong with it.
func (t *Team) check() error {
	if len(t.People) == 0 || len(t.People) > 300 {
		return errors.New("there must be at least one person, and at most 300")
	}
	for role, l := range t.Access {
		if !jobs[role] || role == "admin" {
			return errors.New("the list of jobs isn't right: open it again and retry")
		}
		for _, a := range l {
			if !slices.Contains(allApps, a) {
				return errors.New("there is no app called " + a)
			}
		}
	}
	seen, names, found := map[string]bool{}, map[string]bool{}, false
	for i := range t.People {
		p := &t.People[i]
		p.Name = strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, p.Name))
		if n := len([]rune(p.Name)); n == 0 || n > 60 {
			return errors.New("everybody needs a name of at most 60 letters")
		}
		if !personID.MatchString(p.ID) || seen[p.ID] || !jobs[p.Role] {
			return errors.New("the list of people isn't right: open it again and retry")
		}
		if names[strings.ToLower(p.Name)] {
			return errors.New("two people are called " + p.Name + ": give one another name")
		}
		seen[p.ID], names[strings.ToLower(p.Name)] = true, true
		found = found || p.ID == t.Current
	}
	if !found {
		return errors.New("choose who you are working as")
	}
	return nil
}

// teamOK: there is a list, and it can be read.
func teamOK(dir string) bool {
	var t Team
	b, err := os.ReadFile(filepath.Join(dir, "people.json"))
	return err == nil && json.Unmarshal(b, &t) == nil && t.check() == nil
}

func readTeam(dir string) Team {
	var t Team
	if b, err := os.ReadFile(filepath.Join(dir, "people.json")); err == nil && json.Unmarshal(b, &t) == nil && t.check() == nil {
		return t
	}
	return Team{Current: "me", People: []Person{{ID: "me", Name: "You", Role: "admin"}}}
}

func saveTeam(dir string, t Team) error {
	if err := t.check(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(t, "", " ")
	tmp := filepath.Join(dir, "people.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "people.json"))
}

func (ag *Agent) peopleAPI(w http.ResponseWriter, r *http.Request) {
	var t Team
	if !readJSON(w, r, &t) {
		return
	}
	if err := ag.newTeam(r, &t); err != nil {
		writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	old := readTeam(ag.teamDir())
	by, _ := ag.person(r)
	if err := saveTeam(filepath.Dir(ag.settingsPath), t); err != nil {
		writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	for _, s := range teamNews(old, t) {
		ag.Log("ok", "%s %s", by.Name, s)
	}
	if err := ag.acc.Keep(t); err != nil {
		ag.Log("bad", "The accounts could not be saved: %v", err)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// teamNews says what changed in the list, for the record.
func teamNews(old, now Team) (out []string) {
	was := map[string]Person{}
	for _, p := range old.People {
		was[p.ID] = p
	}
	for _, p := range now.People {
		o, ok := was[p.ID]
		delete(was, p.ID)
		switch {
		case !ok:
			out = append(out, "added "+p.Name+" ("+p.Role+")")
		case o.Role != p.Role:
			out = append(out, "changed the job of "+p.Name+" from "+o.Role+" to "+p.Role)
		case o.Name != p.Name:
			out = append(out, "renamed "+o.Name+" to "+p.Name)
		}
	}
	for _, p := range old.People {
		if _, gone := was[p.ID]; gone {
			out = append(out, "removed "+p.Name)
		}
	}
	for _, role := range []string{"junior", "senior", "manager"} {
		a, b := old.apps(role), now.apps(role)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			out = append(out, "changed what a "+role+" may open to: "+strings.Join(b, ", "))
		}
	}
	return
}

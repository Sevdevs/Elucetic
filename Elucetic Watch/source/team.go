package main

// Who is working, and what their job lets them do. The list is made in Elucetic
// Home. While sign-in is on it is a lock, and Home says who somebody is and what their
// job is. Before that, anyone at this PC can choose. This file is the same in Watch and Respond.

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

type Person struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

type Team struct {
	Current string   `json:"current"`
	People  []Person `json:"people"`
}

var roleNames = map[string]string{"junior": "junior analyst", "senior": "senior analyst", "manager": "manager", "admin": "administrator"}

// may says which jobs can do a thing. An administrator can do everything.
var may = map[string][]string{
	"rules":   {"senior"},            // detection rules, automation, muting
	"setup":   {"senior"},            // devices, network, how long logs are kept
	"serious": {"senior", "manager"}, // close what is high or critical
	"assign":  {"senior", "manager"}, // give work to somebody else
	"targets": {"manager"},           // how fast incidents must be handled
	"office":  {"senior", "manager"}, // the organisation's own details
	"files":   {},                    // have Watch read files on this PC: for administrators only
}

var whatFor = map[string]string{"rules": "change rules", "setup": "change devices and settings", "serious": "close something high or critical", "assign": "give work to somebody else", "targets": "change the time targets", "office": "change the organisation's details", "files": "choose files on this PC"}

// readTeam reads the list. Without one there is one person who can do everything.
func readTeam(home string) Team {
	var t Team
	if b, err := os.ReadFile(filepath.Join(home, "people.json")); err == nil && json.Unmarshal(b, &t) == nil {
		t.People = slices.DeleteFunc(t.People, func(p Person) bool { return p.ID == "" || p.Name == "" || roleNames[p.Role] == "" })
	}
	if len(t.People) == 0 {
		return Team{Current: "me", People: []Person{{ID: "me", Name: accountName(), Role: "admin"}}}
	}
	if !slices.ContainsFunc(t.People, func(p Person) bool { return p.ID == t.Current }) {
		t.Current = t.People[0].ID
	}
	return t
}

// as makes this person the current one. What Home says about their job counts, not the
// file: if that can't be read, everybody would be the administrator of the usual list.
func (t Team) as(p gatePerson) Team {
	who := Person{ID: p.ID, Name: p.Name, Role: p.Role}
	t.People = slices.Clone(t.People)
	if i := slices.IndexFunc(t.People, func(x Person) bool { return x.ID == p.ID }); i >= 0 {
		t.People[i] = who
	} else { // taken off the list a moment ago: they can look, no more
		who.Role = ""
		t.People = append(t.People, who)
	}
	t.Current = p.ID
	return t
}

func (t Team) me() Person {
	for _, p := range t.People {
		if p.ID == t.Current {
			return p
		}
	}
	return Person{ID: "me", Name: accountName(), Role: "admin"}
}

func (p Person) can(what string) bool { return p.Role == "admin" || slices.Contains(may[what], p.Role) }

// cans lists what the person can do, for the page.
func (p Person) cans() map[string]bool {
	m := map[string]bool{}
	for w := range may {
		m[w] = p.can(w)
	}
	return m
}

func (p Person) check(what string) error {
	if p.can(what) {
		return nil
	}
	ask := "an administrator"
	if l := may[what]; len(l) > 0 {
		ask = "a " + roleNames[l[0]] + " or " + ask
	}
	return errors.New("a " + roleNames[p.Role] + " can't " + whatFor[what] + ". Ask " + ask)
}

// accountName is the name of the Windows account, for records made before anybody
// set up a team.
var accountName = sync.OnceValue(func() string {
	u, err := user.Current()
	if err != nil {
		return "You"
	}
	n := strings.TrimSpace(u.Name)
	if n == "" {
		n = u.Username[strings.LastIndexAny(u.Username, `\\/`)+1:]
	}
	if n = clean(n, 60); n == "" {
		return "You"
	}
	return n
})

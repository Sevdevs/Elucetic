package main

// The queue: who has an incident, how far along it is, how long there is left, and
// what belongs to it in the other Elucetic apps.

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Link is something in another app that belongs to the incident: an alert in
// Watch, a finding or scan in Offense, a case or evidence in Forensics.
type Link struct {
	App   string    `json:"app"`
	Kind  string    `json:"kind"`
	Title string    `json:"title"`
	URL   string    `json:"url"`
	Sev   int       `json:"sev,omitempty"`
	By    string    `json:"by"`
	At    time.Time `json:"at"`
}

// Target is how fast an incident should be taken and solved, in minutes.
type Target struct {
	Take int `json:"take"`
	Fix  int `json:"fix"`
}

// By severity, 1 to 4. A common starting point; a manager can change them.
var usualTargets = [5]Target{{}, {1440, 10080}, {240, 4320}, {60, 1440}, {15, 240}}

var appPorts = map[string]string{"watch": "8795", "offense": "8765", "forensics": "8770"}

var outcomes = map[string]string{"": "Not decided", "real": "A real attack", "harmless": "Real, but harmless", "false": "A false alarm"}

// as makes everything until the returned function is called the work of this person.
// One request at a time: what is done is written down under their name.
func (b *Book) as(p gatePerson) (done func()) {
	b.actMu.Lock()
	b.actor = &p
	return func() { b.actor = nil; b.actMu.Unlock() }
}

// team is the list of people, with whoever is doing this as the current one.
func (b *Book) team() Team {
	t := readTeam(b.homeDir)
	if p := b.actor; p != nil {
		t.Current = p.ID
		if t.me().ID != p.ID { // taken off the list a moment ago
			t.People = append(t.People, Person{ID: p.ID, Name: p.Name})
		}
	}
	return t
}

func (b *Book) me() Person {
	p := b.team().me()
	if p.ID == "me" && p.Name == accountName() && b.Me != "" {
		p.Name = b.Me
	}
	return p
}

// stage is "new", "active" or "waiting" while an incident is open.
func (i *Incident) stage() string {
	switch {
	case i.Status == "closed":
		return "closed"
	case i.Stage == "": // from before there were stages
		return "active"
	}
	return i.Stage
}

func (i *Incident) start(who string) {
	if i.Taken.IsZero() {
		i.Taken = time.Now().UTC().Truncate(time.Second)
	}
	if i.Stage != "active" {
		i.Stage = "active"
		i.add(who, "change", "", "Work on it has started")
	}
}

// Assign gives the incident to somebody. Everybody may take one themselves, or give
// back their own; giving work to others is for some jobs only.
func (b *Book) Assign(id, person string) error {
	t := b.team()
	me := b.me()
	name := ""
	if person == me.ID || person == "me" {
		person, name = me.ID, me.Name
	} else if person != "" {
		for _, p := range t.People {
			if p.ID == person {
				name = p.Name
			}
		}
		if name == "" {
			return errors.New("that person isn't in the team any more")
		}
	}
	return b.change(id, func(i *Incident) error {
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		if name == i.Lead {
			return nil
		}
		if person != me.ID && !(person == "" && i.Lead == me.Name) {
			if err := me.check("assign"); err != nil {
				return err
			}
		}
		if name != "" && name == me.Name && i.Lead != "" {
			if err := me.check("assign"); err != nil {
				return errors.New(i.Lead + " has this one. Ask a senior analyst to give it to you")
			}
		}
		was := i.Lead
		i.Lead = name
		switch {
		case name == "":
			i.add(me.Name, "change", "", was+" gave it back to the queue")
			i.Stage = "new"
		case name == me.Name:
			i.add(me.Name, "change", "", name+" took it")
			i.start(me.Name)
		default:
			i.add(me.Name, "change", "", "Given to "+name)
		}
		return nil
	})
}

// Stage moves an open incident along.
func (b *Book) SetStage(id, to string) error {
	return b.change(id, func(i *Incident) error {
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		if i.stage() == to {
			return nil
		}
		switch to {
		case "active":
			i.start(b.who())
		case "waiting":
			i.Stage = "waiting"
			i.add(b.who(), "change", "", "Waiting for somebody or something else")
		case "new":
			i.Stage = "new"
			i.add(b.who(), "change", "", "Back to new")
		default:
			return errors.New("no such status")
		}
		return nil
	})
}

// goodLink accepts only pages of the other Elucetic apps on this PC.
func goodLink(l *Link) error {
	u, err := url.Parse(l.URL)
	if err != nil || u.Scheme != "http" || u.Host != "127.0.0.1:"+appPorts[l.App] || appPorts[l.App] == "" || u.User != nil || len(l.URL) > 600 {
		return errors.New("only things from Watch, Offense and Forensics can be linked")
	}
	if l.Title = clean(strings.ReplaceAll(l.Title, "\n", " "), 200); l.Title == "" {
		return errors.New("the link has no title")
	}
	l.Kind = clean(l.Kind, 30)
	l.Sev = min(max(l.Sev, 0), 4)
	return nil
}

func (i *Incident) link(l Link, who string) bool {
	if len(i.Links) >= 200 || slices.ContainsFunc(i.Links, func(x Link) bool { return x.URL == l.URL }) {
		return false
	}
	l.By, l.At = who, time.Now().UTC().Truncate(time.Second)
	i.Links = append(i.Links, l)
	return true
}

var appNames = map[string]string{"watch": "Watch", "offense": "Offense", "forensics": "Forensics"}

func (b *Book) AddLink(id string, l Link) error {
	if err := goodLink(&l); err != nil {
		return err
	}
	return b.change(id, func(i *Incident) error {
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		if !i.link(l, b.who()) {
			return errors.New("that is already part of this incident")
		}
		i.add(b.who(), "change", "", "Added from "+appNames[l.App]+": "+l.Title)
		return nil
	})
}

func (b *Book) DropLink(id, u string) error {
	return b.change(id, func(i *Incident) error {
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		for n, l := range i.Links {
			if l.URL == u {
				i.Links = append(i.Links[:n:n], i.Links[n+1:]...)
				i.add(b.who(), "change", "", "Taken out: "+l.Title)
				return nil
			}
		}
		return nil
	})
}

// due is the next moment that matters: taking it, or solving it.
func (b *Book) due(i *Incident) (at time.Time, what string) {
	if i.Status == "closed" {
		return
	}
	t := b.targets()[min(max(i.Sev, 1), 4)]
	came := i.Came
	if came.IsZero() {
		came = i.Found
	}
	if i.stage() == "new" && i.Taken.IsZero() {
		return came.Add(time.Duration(t.Take) * time.Minute), "take"
	}
	return came.Add(time.Duration(t.Fix) * time.Minute), "fix"
}

func (b *Book) targets() [5]Target {
	if b.Targets[4].Fix == 0 {
		return usualTargets
	}
	return b.Targets
}

func (b *Book) SetTargets(q map[string]string) error {
	var t [5]Target
	for s := 1; s <= 4; s++ {
		a, e1 := strconv.Atoi(q["take"+strconv.Itoa(s)])
		f, e2 := strconv.Atoi(q["fix"+strconv.Itoa(s)])
		if e1 != nil || e2 != nil || a < 1 || f < 1 || a > 525600 || f > 525600 {
			return errors.New("every target needs a time")
		}
		if a > f {
			return errors.New("taking an incident can't take longer than solving it")
		}
		t[s] = Target{a, f}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Targets = t
	return b.saveSettings()
}

// joins finds the open incident a new alert belongs to: the same device, not
// more than a day apart.
func (b *Book) joins(device string, practice bool, now time.Time) *Incident {
	var best *Incident
	for _, i := range b.Incidents {
		if i.Status == "open" && i.Device != "" && i.Device == device && i.Practice == practice && now.Sub(i.lastAlert()) < 24*time.Hour && (best == nil || i.lastAlert().After(best.lastAlert())) {
			best = i
		}
	}
	return best
}

func (i *Incident) lastAlert() (t time.Time) {
	for _, l := range i.Links {
		if l.App == "watch" && l.At.After(t) {
			t = l.At
		}
	}
	return
}

// line is what Elucetic Home says about Respond.
func (b *Book) line() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, need := 0, false
	for _, i := range b.Incidents {
		if i.Status != "open" {
			continue
		}
		if i.Practice && i.From == "" { // training that somebody left lying
			continue
		}
		n++
		at, _ := b.due(i)
		need = need || time.Now().After(at) || (i.Sev >= 3 && i.stage() == "new")
	}
	if n == 0 {
		return "All quiet", false
	}
	if n == 1 {
		return "1 open incident", need
	}
	return strconv.Itoa(n) + " open incidents", need
}

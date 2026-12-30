package main

// Handing an alert to Elucetic Respond: a file in Respond's inbox folder. That
// works whether or not Respond is running, and needs no open door between the apps.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (a *App) sendToRespond(id, by string) error {
	a.h.mu.Lock()
	defer a.h.mu.Unlock()
	for _, x := range a.h.alerts {
		if x.ID == id {
			return a.handBy(x, "", by)
		}
	}
	return errors.New("no such alert")
}

// hand is for automation: nobody pressed a button.
func (a *App) hand(x *Alert, owner string) error {
	by := readTeam(a.home).me().Name
	if newGate(a.home).on() { // then the current person in the list says nothing about who is here
		by = "Elucetic Watch"
	}
	return a.handBy(x, owner, by)
}

// handBy gives one alert over, to somebody if owner is the number of a person. The hub is locked.
func (a *App) handBy(x *Alert, owner, by string) error {
	if _, err := os.Stat(filepath.Join(a.respond, "elucetic-app.json")); err != nil {
		return errors.New("Elucetic Respond isn't installed next to Watch")
	}
	r, dev, addr := a.h.rule(x.Rule), "Several devices", ""
	if d := a.h.devs[x.Dev]; d != nil {
		dev, addr = d.Name, d.IP
	} else if x.Dev != "" {
		dev = "Removed device"
	}
	if r == nil {
		r = &Rule{ID: x.Rule, Name: "A rule that was removed"}
	}
	team := readTeam(a.home)
	for _, p := range team.People {
		if p.ID == owner {
			owner = p.Name
		}
	}
	y := *x
	y.Found = nil
	y.Events = append([]Event{}, x.Events...)
	y.Events = append(y.Events, foundEvents(x)...)
	inbox := filepath.Join(a.respond, "respond-data", "inbox")
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(inbox, "watch-"+x.ID+".json"), map[string]any{"from": "Elucetic Watch", "alert": y, "rule": r, "device": dev, "address": addr, "practice": x.Dev == demoID, "owner": owner, "by": by}); err != nil {
		return err
	}
	x.Sent, a.h.dirty = true, true
	return nil
}

// foundEvents writes the rows a person's own rule found as log lines.
func foundEvents(x *Alert) (out []Event) {
	if x.Found == nil {
		return
	}
	for _, r := range x.Found.Rows {
		e := Event{T: x.Last, Dev: x.Dev, Src: "rule", Kind: kOther}
		var words []string
		for i, c := range x.Found.Cols {
			if i >= len(r) || r[i] == nil || r[i] == "" {
				continue
			}
			s := fmt.Sprint(r[i])
			if c.Type == "datetime" {
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
					e.T = t
					continue
				}
			}
			if a := ip(s); a != "" && e.IP == "" {
				e.IP = a
			}
			words = append(words, c.Name+": "+s)
		}
		e.Msg = clean(strings.Join(words, "  "), maxMsg)
		out = append(out, e)
	}
	return
}

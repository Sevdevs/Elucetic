package main

// Who changed a file. Windows (event 4663) and the audit log of Linux write that down
// when an administrator told them to. It is remembered for a while, and joined to the
// change when the folder is looked at.

import (
	"errors"
	"slices"
	"strings"
	"time"

	"elucetic-watch/files"
)

type whoDid struct {
	at         time.Time
	user, with string
}

const (
	whoLong = 10 * time.Minute
	whoMost = 20000
)

func whoKey(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = strings.ToLower(p)
	}
	return p
}

func parent(p string) string { return p[:max(0, strings.LastIndexAny(p, `\/`))] }

// whoSays takes an event that names somebody who changed a file. The hub is locked.
func (h *Hub) whoSays(e *Event) {
	w := whoDid{at: e.T}
	path := ""
	switch {
	case e.Src == "who":
		path, w.user, w.with = e.F["path"], e.User, e.F["with"]
	case e.F["event"] == "4663" && e.raw["ObjectType"] == "File":
		path, w.user, w.with = clean(e.raw["ObjectName"], 500), clean(e.raw["SubjectUserName"], 200), clean(e.raw["ProcessName"], 500)
		if strings.HasSuffix(w.user, "$") { // the computer itself
			w.user = "Windows"
		}
	}
	if path == "" || w.user == "" {
		return
	}
	m := h.who[e.Dev]
	if m == nil {
		if h.who == nil {
			h.who = map[string]map[string]whoDid{}
		}
		m = map[string]whoDid{}
		h.who[e.Dev] = m
	}
	if len(m) >= whoMost {
		for k, x := range m {
			if w.at.Sub(x.at) > whoLong {
				delete(m, k)
			}
		}
		if len(m) >= whoMost {
			clear(m)
		}
	}
	if x, ok := m[whoKey(path)]; !ok || !w.at.Before(x.at) {
		m[whoKey(path)] = w
	}
}

// whoWas adds the name to a change. The hub is locked.
func (h *Hub) whoWas(e *Event) {
	m := h.who[e.Dev]
	if e.Kind != kFile || len(m) == 0 {
		return
	}
	fresh := func(p string) (whoDid, bool) {
		x, ok := m[whoKey(p)]
		return x, ok && e.T.Sub(x.at) < whoLong
	}
	p := e.F["path"]
	var w whoDid
	ok := false
	if e.F["act"] == files.Many { // whoever did the most of it
		n, best := map[string]int{}, 0
		under := whoKey(p)
		for k, x := range m {
			if e.T.Sub(x.at) < whoLong && strings.HasPrefix(k, under) {
				id := x.user + "\x00" + x.with
				if n[id]++; n[id] > best {
					best, w, ok = n[id], x, true
				}
			}
		}
	} else if w, ok = fresh(p); !ok {
		w, ok = fresh(parent(p)) // a file that was moved in is only written down for its folder
	}
	if !ok {
		return
	}
	e.User, e.F["with"] = w.user, w.with
	msg := " by " + w.user
	if w.with != "" {
		msg += " with " + w.with[strings.LastIndexAny(w.with, `\/`)+1:]
	}
	if e.F["act"] == files.Many {
		msg = ". Most of it" + msg
	}
	e.Msg = clean(e.Msg+msg, maxMsg)
}

// RecordWho has Windows write down who changes the watched folders, or no longer.
func (h *Hub) RecordWho(on bool) error {
	h.mu.Lock()
	roots, before := slices.Clone(h.set.Folders), slices.Clone(h.set.WhoFor)
	h.mu.Unlock()
	if on && len(roots) == 0 {
		return errors.New("choose a folder first, and save it")
	}
	if on {
		if err := recordWho(roots, true); err != nil {
			return err
		}
		for _, r := range before {
			if !slices.Contains(roots, r) {
				roots = append(roots, r) // still has the entry
			}
		}
	} else {
		if len(before) > 0 {
			if err := recordWho(before, false); err != nil {
				return err
			}
		}
		roots = nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.set.WhoFor, h.dirty = roots, true
	return nil
}

// whoWait gives the log a moment: the names come by another way than the changes.
func (h *Hub) whoWait() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.set.WhoFor) > 0 {
		return 7 * time.Second
	}
	return 0
}

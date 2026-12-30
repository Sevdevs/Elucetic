package main

// Accounts at cloud services whose audit logs Watch fetches itself (package cloud). Their
// keys are in clouds.bin, which only this Windows user on this PC can open. The page
// never gets a key back.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"elucetic-watch/cloud"
	"elucetic-watch/logfile"
)

type Account struct {
	ID      string            `json:"id"` // of its device
	Service string            `json:"service"`
	Fields  map[string]string `json:"fields"`
	Until   time.Time         `json:"until"` // up to here everything was read
	Seen    map[string]int64  `json:"seen"`  // what was read already, and when; services can be late
	Error   string            `json:"error"`
	Looked  time.Time         `json:"looked"`

	busy bool
}

const (
	cloudEvery = 5 * time.Minute
	cloudBack  = 24 * time.Hour     // the first time
	cloudMost  = 7 * 24 * time.Hour // after Watch was off for long
	cloudStep  = 6 * time.Hour
)

var cloudClient = cloud.New()

func (h *Hub) cloudFile() string { return filepath.Join(h.dir, "clouds.bin") }

func (h *Hub) loadClouds() {
	b, err := os.ReadFile(h.cloudFile())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		b, err = unseal(b)
	}
	var l []*Account
	if err == nil {
		err = json.Unmarshal(b, &l)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.cloudBad = "The keys of your cloud accounts can't be opened. That happens on another PC or as another Windows user: remove the accounts and add them again."
		return
	}
	h.clouds = l
}

// saveClouds: the hub is locked.
func (h *Hub) saveClouds() error {
	b, err := json.Marshal(h.clouds)
	if err != nil {
		return err
	}
	if b, err = seal(b); err != nil {
		return fmt.Errorf("Windows couldn't encrypt the keys: %w", err)
	}
	tmp := h.cloudFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.cloudFile())
}

// AddCloud tries the key first, and keeps it only if it works.
func (h *Hub) AddCloud(service, name string, fields map[string]string) error {
	s := cloud.Find(service)
	if s == nil {
		return errors.New("choose a service")
	}
	fields, err := s.Check(fields)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	now := time.Now()
	err = s.Fetch(ctx, cloudClient, fields, now.Add(-10*time.Minute), now, func(cloud.Record) {})
	var part cloud.Partial
	if err != nil && !errors.As(err, &part) {
		return err
	}
	if name = clean(strings.TrimSpace(name), 60); name == "" {
		name = s.Name
	}
	a := &Account{ID: newID(), Service: service, Fields: fields, Until: now.Add(-cloudBack), Seen: map[string]int64{}}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clouds) >= 50 {
		return errors.New("50 accounts at most")
	}
	h.devs[a.ID] = &Device{ID: a.ID, Name: name, Kind: "cloud", Added: now}
	h.clouds, h.cloudBad, h.dirty = append(h.clouds, a), "", true
	if err := h.saveClouds(); err != nil {
		h.clouds = h.clouds[:len(h.clouds)-1]
		delete(h.devs, a.ID)
		return err
	}
	go h.fetchCloud(a)
	return nil
}

// dropCloud forgets the account of a device that is removed, with its key. The hub is locked.
func (h *Hub) dropCloud(id string) error {
	n := len(h.clouds)
	h.clouds = slices.DeleteFunc(h.clouds, func(a *Account) bool { return a.ID == id })
	if len(h.clouds) == n {
		return nil
	}
	return h.saveClouds()
}

func (h *Hub) cloudLoop() {
	h.loadClouds()
	time.Sleep(10 * time.Second)
	for {
		h.mu.Lock()
		l := slices.Clone(h.clouds)
		h.mu.Unlock()
		for _, a := range l {
			h.mu.Lock()
			due := time.Since(a.Looked) >= cloudEvery
			h.mu.Unlock()
			if due {
				h.fetchCloud(a)
			}
		}
		time.Sleep(20 * time.Second)
	}
}

func cloudEvent(r cloud.Record, now time.Time) Event {
	l := logfile.Parse(r.JSON, "")
	e := parseAgent(AgentLine{T: l.T, Prog: "cloud", UID: "file", Msg: r.JSON[:min(len(r.JSON), 8000)], Kind: l.Kind, F: l.F}, now)
	switch e.F["result"] { // so that the rules about guessing passwords count here too
	case "worked":
		e.Kind = kLoginOK
	case "failed":
		e.Kind = kLoginFail
	}
	return e
}

func (h *Hub) fetchCloud(a *Account) {
	s := cloud.Find(a.Service)
	h.mu.Lock()
	if s == nil || a.busy {
		h.mu.Unlock()
		return
	}
	a.busy = true
	until, seen := a.Until, a.Seen
	h.mu.Unlock()
	if seen == nil {
		seen = map[string]int64{}
	}
	var failed error
	gone := false
	for !gone {
		now := time.Now()
		if old := now.Add(-cloudMost); until.Before(old) {
			until = old
		}
		to := until.Add(cloudStep)
		if to.After(now) {
			to = now
		}
		from := until.Add(-s.Lag())
		var evs []Event
		fresh := map[string]int64{}
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Minute)
		err := s.Fetch(ctx, cloudClient, a.Fields, from, to, func(r cloud.Record) {
			if r.ID != "" {
				if _, ok := seen[r.ID]; ok {
					return
				}
				if _, ok := fresh[r.ID]; ok {
					return
				}
				fresh[r.ID] = to.Unix()
			}
			evs = append(evs, cloudEvent(r, now))
		})
		stop()
		var part cloud.Partial
		if failed = err; err != nil && !errors.As(err, &part) {
			break // nothing is kept, so nothing is missed: the same again next time
		}
		slices.SortStableFunc(evs, func(x, y Event) int { return x.T.Compare(y.T) })
		if len(evs) > 0 {
			h.Ingest(a.ID, evs)
			h.Save()
		}
		h.mu.Lock()
		for id, at := range seen { // what can't come again is forgotten
			if to.Unix()-at > int64((2*s.Lag()+cloudStep)/time.Second) {
				delete(seen, id)
			}
		}
		for id, at := range fresh {
			seen[id] = at
		}
		until = to
		a.Until, a.Seen = until, seen
		gone = !slices.Contains(h.clouds, a)
		if !gone {
			_ = h.saveClouds()
		}
		h.mu.Unlock()
		if now.Sub(to) < time.Second {
			break
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	a.busy, a.Looked, a.Error = false, time.Now(), ""
	if failed != nil {
		a.Error = clean(strings.ReplaceAll(failed.Error(), "\n", "; "), 600)
	}
	if d := h.devs[a.ID]; d != nil {
		d.Sources = []Source{{Name: s.Name, OK: failed == nil, Note: a.Error}}
		if failed == nil {
			d.Last, d.silent = time.Now(), false
		}
	}
}

// cloudState is for the page: everything but the keys. The hub is locked.
func (h *Hub) cloudState() map[string]any {
	l := []map[string]any{}
	for _, a := range h.clouds {
		x := map[string]any{"id": a.ID, "service": a.Service, "error": a.Error, "looked": a.Looked, "until": a.Until, "busy": a.busy}
		if d := h.devs[a.ID]; d != nil {
			x["name"], x["count"] = d.Name, d.Count
		}
		l = append(l, x)
	}
	return map[string]any{"accounts": l, "problem": h.cloudBad}
}

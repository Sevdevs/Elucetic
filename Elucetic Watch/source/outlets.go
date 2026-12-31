package main

// Messages about alerts to people who aren't at this screen (package outlet). An attack
// gives many alerts, so the first goes out at once and what follows is collected. The
// links and the mail password are in outlets.bin, encrypted for this Windows user; the
// page never gets them back.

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

	"elucetic-watch/outlet"
)

const (
	outWait    = 10 * time.Second // the first alerts of an attack go together
	outEvery   = 10 * time.Minute // after that, one message at most in this time
	outLines   = 10
	outMost    = 500
	outOldest  = time.Hour // what is older was no news any more, such as the last day of a new device
	outletsMax = 10
)

// Outlet is one place that gets messages.
type Outlet struct {
	ID     string            `json:"id"`
	Kind   string            `json:"kind"`
	Name   string            `json:"name"`
	Sev    int               `json:"sev"` // from this severity on
	Fields map[string]string `json:"fields"`

	wait  []outlet.Line
	since time.Time // of the first one in wait
	sent  time.Time
	retry time.Time
	fails int
	err   string
}

func (h *Hub) outletFile() string { return filepath.Join(h.dir, "outlets.bin") }

func (h *Hub) loadOutlets() {
	b, err := os.ReadFile(h.outletFile())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		b, err = unseal(b)
	}
	var l []*Outlet
	if err == nil {
		err = json.Unmarshal(b, &l)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.outletBad = "The settings for messages can't be opened. That happens on another PC or as another Windows user: add them again."
		return
	}
	h.outlets = l
}

// saveOutlets: the hub is locked.
func (h *Hub) saveOutlets() error {
	b, err := json.Marshal(h.outlets)
	if err != nil {
		return err
	}
	if b, err = seal(b); err != nil {
		return fmt.Errorf("Windows couldn't encrypt it: %w", err)
	}
	tmp := h.outletFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	h.outletBad = ""
	return os.Rename(tmp, h.outletFile())
}

var sendOut = outlet.Send

const outFoot = "Look in Elucetic, under Alerts, before you do anything. This message has no links on purpose."

// AddOutlet sends a message first, and keeps the settings only when that works.
func (h *Hub) AddOutlet(kind, name string, sev int, fields map[string]string) error {
	f, err := outlet.Check(kind, fields)
	if err != nil {
		return err
	}
	if sev < 1 || sev > 4 {
		return errors.New("choose which alerts to send")
	}
	h.mu.Lock()
	n := len(h.outlets)
	h.mu.Unlock()
	if n >= outletsMax {
		return fmt.Errorf("%d places is the most", outletsMax)
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if err := sendOut(ctx, kind, f, outlet.Message{Head: "Elucetic can reach you here", Foot: "From now on, alerts of the severity you chose come here. This message has no links on purpose."}); err != nil {
		return err
	}
	if name = clean(name, 60); name == "" {
		for _, k := range outlet.Kinds {
			if k.ID == kind {
				name = k.Name
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.outlets = append(h.outlets, &Outlet{ID: newID(), Kind: kind, Name: name, Sev: sev, Fields: f})
	return h.saveOutlets()
}

func (h *Hub) DropOutlet(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := len(h.outlets)
	if h.outlets = slices.DeleteFunc(h.outlets, func(o *Outlet) bool { return o.ID == id }); len(h.outlets) == n {
		return errors.New("that one is gone already")
	}
	return h.saveOutlets()
}

// outletsFor is for the page, without anything secret. The hub is locked.
func (h *Hub) outletsFor() map[string]any {
	l := []map[string]any{}
	for _, o := range h.outlets {
		to := ""
		if o.Kind == "email" {
			to = o.Fields["to"]
		}
		l = append(l, map[string]any{"id": o.ID, "kind": o.Kind, "name": o.Name, "sev": o.Sev, "to": to, "sent": o.sent, "error": o.err, "waiting": len(o.wait)})
	}
	return map[string]any{"list": l, "kinds": outlet.Kinds, "problem": h.outletBad}
}

// sendFor puts an alert in line for everybody who wants to hear of it. The hub is locked.
func (h *Hub) sendFor(a *Alert, was int, now time.Time) {
	if a.Status != "open" || now.Sub(a.Last) > outOldest {
		return
	}
	dev := a.Dev
	if d := h.devs[a.Dev]; d != nil {
		if dev = d.Name; d.Kind == "demo" {
			return
		}
	}
	for _, o := range h.outlets {
		if a.Sev < o.Sev || was >= o.Sev || len(o.wait) >= outMost {
			continue
		}
		if len(o.wait) == 0 {
			o.since = now
		}
		o.wait = append(o.wait, outlet.Line{At: a.Last.Local(), Sev: []string{"", "Low", "Medium", "High", "Critical"}[a.Sev], Device: dev, Title: a.Title})
	}
}

func outMessage(l []outlet.Line) outlet.Message {
	rank := map[string]int{"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
	l = slices.Clone(l)
	slices.SortStableFunc(l, func(a, b outlet.Line) int { return rank[b.Sev] - rank[a.Sev] })
	m := outlet.Message{Lines: l, Foot: outFoot}
	if m.Head = l[0].Sev + " alert on " + l[0].Device + ": " + l[0].Title; len(l) > 1 {
		devs := map[string]bool{}
		for _, x := range l {
			devs[x.Device] = true
		}
		where := l[0].Device
		if len(devs) > 1 {
			where = fmt.Sprintf("%d devices", len(devs))
		}
		m.Head = fmt.Sprintf("%d alerts on %s, the worst is %s", len(l), where, strings.ToLower(l[0].Sev))
	}
	if len(l) > outLines {
		m.Lines, m.More = l[:outLines], len(l)-outLines
	}
	return m
}

// sendOutlets sends what is due. One place that doesn't answer doesn't hold up another.
func (h *Hub) sendOutlets(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, o := range h.outlets {
		if len(o.wait) == 0 || now.Sub(o.since) < outWait || now.Sub(o.sent) < outEvery || now.Before(o.retry) {
			continue
		}
		l := o.wait
		o.wait, o.retry = nil, now.Add(2*time.Minute) // while it is on its way
		o.sent = now
		go func() {
			ctx, stop := context.WithTimeout(context.Background(), time.Minute)
			defer stop()
			err := sendOut(ctx, o.Kind, o.Fields, outMessage(l))
			h.mu.Lock()
			defer h.mu.Unlock()
			if err == nil {
				o.err, o.fails, o.retry = "", 0, time.Time{}
				return
			}
			o.err, o.sent = err.Error(), time.Time{}
			o.retry = time.Now().Add(min(time.Minute<<min(o.fails, 5), 30*time.Minute))
			o.fails++
			o.wait = append(l, o.wait...) // nothing is lost: it goes again, together with what is new
			o.wait, o.since = o.wait[:min(len(o.wait), outMost)], now
		}()
	}
}

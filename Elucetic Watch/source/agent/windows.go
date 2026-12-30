//go:build windows

package main

// The Windows side: which logs to follow, and what the machine looks like.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"elucetic-watch/win"
)

func defaultConfig() string { return filepath.Join(home(), "data", "agent.json") }

func lookInside() any { f := win.ReadFacts(); return &f }

func readHealth() map[string]any {
	h := win.Look()
	return map[string]any{"cpu": h.CPU, "mem": h.Mem, "disk": h.Disk, "uptime": h.Uptime, "os": h.OS}
}

func systemFiles(old map[string]string) (now map[string]string, news []Line) {
	now, said := win.StartNews(old)
	for _, s := range said {
		news = append(news, Line{T: time.Now(), Prog: "files", UID: "0", File: s.Path, Act: s.Act, New: s.New, Old: s.Old, Msg: s.Msg})
	}
	return
}

type source struct {
	mu   sync.Mutex
	logs []map[string]any
}

func (s *source) state() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logs
}

type waiting struct {
	name string
	at   string
	raw  win.Raw
}

func (s *source) follow(st State, out chan<- Line) {
	places := map[string]win.Place{}
	for k, v := range st.Places {
		places[k] = v
	}
	for {
		var all []waiting
		var logs []map[string]any
		busy := false
		for _, c := range win.Channels {
			raw, more, err := win.Read(c.Name, c.Pick, places[c.Key])
			for _, r := range raw {
				all = append(all, waiting{c.Key, r.At, r})
			}
			if len(raw) > 0 {
				places[c.Key] = raw[len(raw)-1].After
			}
			busy = busy || more
			l := map[string]any{"name": c.Label, "ok": err == nil}
			if err != nil {
				l["note"] = explain(err)
			}
			logs = append(logs, l)
		}
		s.mu.Lock()
		s.logs = logs
		s.mu.Unlock()
		// Together and in order: a rule may need a line from another log first.
		sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
		for _, w := range all {
			out <- Line{XML: w.raw.XML, done: func(st *State) {
				if st.Places == nil {
					st.Places = map[string]win.Place{}
				}
				st.Places[w.name] = w.raw.After
			}}
		}
		if !busy {
			time.Sleep(5 * time.Second)
		}
	}
}

func explain(err error) string {
	switch {
	case errors.Is(err, win.ErrAccessDenied):
		return "Windows doesn't let the agent read it. Install the agent again"
	case errors.Is(err, win.ErrNoChannel):
		return "This PC doesn't have this log"
	}
	return fmt.Sprintf("Windows says: %v", err)
}

// logTo writes problems to a file of 1 MB at most: a service has no window.
func logTo(path string) {
	say = func(a ...any) {
		if fi, err := os.Stat(path); err == nil && fi.Size() > 1<<20 {
			_ = os.Rename(path, path+".old")
		}
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = fmt.Fprintf(f, "%s  %s", time.Now().Format(time.RFC3339), fmt.Sprintln(a...))
			_ = f.Close()
		}
	}
}

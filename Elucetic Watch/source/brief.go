package main

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

// What Elucetic Home shows about Watch on its Overview, and what the search box finds in
// it. Home asks for these itself, from the control centre. A browser always says where a
// request comes from, so a request that says so is a page and is refused.

type briefDevice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	System string `json:"system"`
	Lines  int    `json:"lines"`
	Status string `json:"status"`
	Open   int    `json:"open"`
	Worst  int    `json:"worst"`
}

type briefAlert struct {
	ID    string    `json:"id"`
	Title string    `json:"title"`
	Dev   string    `json:"dev"`
	Sev   int       `json:"sev"`
	Last  time.Time `json:"last"`
	Open  bool      `json:"open"`
}

type foundItem struct {
	Title string `json:"title"`
	Sub   string `json:"sub"`
	URL   string `json:"url"`
	Need  bool   `json:"need"`
}

const here = "http://127.0.0.1:8795/"

// status says how a device is doing.
func (d *Device) status(now time.Time) string {
	switch {
	case d.Kind == "agent" && now.Sub(d.Last) > 90*time.Second:
		return "offline"
	case d.Kind == "cloud" && len(d.Sources) > 0 && !d.Sources[0].OK:
		return "offline"
	case (d.Kind == "syslog" || d.Kind == "cloud") && d.Last.IsZero():
		return "waiting"
	case d.Kind == "syslog" && now.Sub(d.Last) > 24*time.Hour:
		return "quiet"
	}
	return "online"
}

// HalfHours counts each device's events in the last 24 hours, in 48 steps, the newest last.
func (s *Store) HalfHours(now time.Time) map[string]*[48]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]*[48]int{}
	for i := len(s.ring) - 1; i >= 0; i-- {
		n := int(now.Sub(s.ring[i].T) / (30 * time.Minute))
		if n >= 0 && n < 48 && !s.ring[i].T.After(now) {
			c := out[s.ring[i].Dev]
			if c == nil {
				c = &[48]int{}
				out[s.ring[i].Dev] = c
			}
			c[47-n]++
		}
	}
	return out
}

func (h *Hub) brief(now time.Time) map[string]any {
	counts := h.store.HalfHours(now)
	h.mu.Lock()
	defer h.mu.Unlock()
	names, open, worst := map[string]string{}, map[string]int{}, map[string]int{}
	for _, d := range h.devs {
		names[d.ID] = d.Name
	}
	all, urgent, alerts := 0, 0, []briefAlert{}
	for _, a := range h.alerts {
		on := a.Status == "open"
		if on {
			all++
			open[a.Dev]++
			worst[a.Dev] = max(worst[a.Dev], a.Sev)
			if a.Sev >= sevHigh {
				urgent++
			}
		}
		alerts = append(alerts, briefAlert{a.ID, a.Title, names[a.Dev], a.Sev, a.Last, on})
	}
	sort.SliceStable(alerts, func(i, j int) bool {
		x, y := alerts[i], alerts[j]
		if x.Open != y.Open {
			return x.Open
		}
		if x.Open && x.Sev != y.Sev {
			return x.Sev > y.Sev
		}
		return x.Last.After(y.Last)
	})
	devs := []briefDevice{}
	for _, d := range h.devs {
		b := briefDevice{ID: d.ID, Name: d.Name, IP: d.IP, Status: d.status(now), Open: open[d.ID], Worst: worst[d.ID]}
		if d.Health != nil {
			b.System = d.Health.OS
		}
		if c := counts[d.ID]; c != nil {
			for _, n := range c {
				b.Lines += n
			}
		}
		devs = append(devs, b)
	}
	sort.SliceStable(devs, func(i, j int) bool {
		if devs[i].Worst != devs[j].Worst {
			return devs[i].Worst > devs[j].Worst
		}
		return devs[i].Lines > devs[j].Lines
	})
	return map[string]any{"open": all, "urgent": urgent, "alerts": alerts[:min(len(alerts), 6)], "devices": devs, "lines": counts}
}

func (h *Hub) find(q string) []foundItem {
	h.mu.Lock()
	defer h.mu.Unlock()
	hit := func(s ...string) bool { return strings.Contains(strings.ToLower(strings.Join(s, "\n")), q) }
	out, names := []foundItem{}, map[string]string{}
	for _, d := range h.devs {
		names[d.ID] = d.Name
	}
	for _, open := range []bool{true, false} {
		for i := len(h.alerts) - 1; i >= 0 && len(out) < 5; i-- {
			if a := h.alerts[i]; (a.Status == "open") == open && hit(a.Title, names[a.Dev]) {
				sub := "Alert, closed"
				if open {
					sub = "Open alert on " + names[a.Dev]
				}
				out = append(out, foundItem{a.Title, sub, here + "#alert=" + a.ID, open && a.Sev >= sevHigh})
			}
		}
	}
	for _, d := range h.devs {
		if hit(d.Name, d.IP) {
			out = append(out, foundItem{d.Name, strings.TrimSuffix("Device, "+d.IP, ", "), here + "#devices", false})
		}
	}
	for _, n := range h.nets {
		for _, x := range n.Hosts {
			if name := firstOf(x.Given, x.Name, x.Maker, x.IP); hit(x.Given, x.Name, x.Maker, x.IP, x.MAC) {
				out = append(out, foundItem{name, "On your network, " + x.IP, here + "#map", x.New})
			}
		}
	}
	return out[:min(len(out), 9)]
}

func firstOf(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func serveBrief(mux *http.ServeMux, brief func() any, find func(q string) []foundItem) {
	mux.HandleFunc("/brief", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Origin") != "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))); q != "" {
			writeJSON(w, 200, map[string]any{"items": find(q)})
			return
		}
		writeJSON(w, 200, brief())
	})
}

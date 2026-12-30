package main

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

// What Elucetic Home shows about Respond on its Overview, and what the search box finds in
// it. Home asks for these itself, from the control centre. A browser always says where a
// request comes from, so a request that says so is a page and is refused.

type briefIncident struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Sev   int    `json:"sev"`
	Done  int    `json:"done"`
	All   int    `json:"all"`
	Lead  string `json:"lead"`
	Late  bool   `json:"late"`
}

type foundItem struct {
	Title string `json:"title"`
	Sub   string `json:"sub"`
	URL   string `json:"url"`
	Need  bool   `json:"need"`
}

func (b *Book) brief(now time.Time) map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	list, late, free := []briefIncident{}, 0, 0
	for _, i := range b.Incidents {
		if i.Status != "open" || i.Practice && i.From == "" { // training that somebody left lying
			continue
		}
		x := briefIncident{ID: i.ID, Title: i.Title, Sev: i.Sev, Lead: i.Lead}
		for _, t := range i.Tasks {
			if x.All++; t.State != "open" {
				x.Done++
			}
		}
		at, _ := b.due(i)
		if x.Late = now.After(at); x.Late {
			late++
		}
		if i.Lead == "" {
			free++
		}
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool {
		x, y := list[i], list[j]
		if x.Late != y.Late {
			return x.Late
		}
		if x.Sev != y.Sev {
			return x.Sev > y.Sev
		}
		return x.ID > y.ID
	})
	return map[string]any{"open": len(list), "late": late, "free": free, "incidents": list[:min(len(list), 6)]}
}

func (b *Book) find(q string) []foundItem {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []foundItem{}
	for _, i := range b.Incidents {
		text := i.ID + "\n" + i.Title + "\n" + i.Device + "\n" + i.Summary
		for _, c := range i.Clues {
			text += "\n" + c.V
		}
		if strings.Contains(strings.ToLower(text), q) {
			sub := "Incident, closed"
			if i.Status == "open" {
				sub = "Open incident " + i.ID
			}
			out = append(out, foundItem{i.Title, sub, "http://127.0.0.1:8775/#incident=" + i.ID, i.Status == "open" && i.Sev >= 3})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL > out[j].URL })
	return out[:min(len(out), 6)]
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

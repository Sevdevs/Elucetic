package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The Overview and the search box show what is in the other apps. Elucetic Home asks each
// running app for its short summary (or, with q, for what it finds) and passes that on,
// so that one page never has to read another app's.

// briefs are the apps that answer /brief. The Vault does not: nobody but its own page may
// learn what it holds.
var briefs = map[string]bool{"watch": true, "respond": true, "forensics": true, "offense": true}

var askBrief = func(app App, q, cookie string) (json.RawMessage, bool) {
	u, err := url.Parse(app.URL)
	if err != nil {
		return nil, false
	}
	u.Path, u.RawQuery = "/brief", url.Values{"q": {q}}.Encode()
	c := http.Client{Timeout: 3 * time.Second}
	ask, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false
	}
	if cookie != "" { // each app decides for itself what this person may see
		ask.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	r, err := c.Do(ask)
	if err != nil {
		return nil, false
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	return b, err == nil && r.StatusCode == 200 && json.Valid(b)
}

func (ag *Agent) askAll(q, cookie string) map[string]json.RawMessage {
	var wg sync.WaitGroup
	var mu sync.Mutex
	out := map[string]json.RawMessage{}
	for _, m := range ag.Mods {
		ag.mu.Lock()
		up := ag.status[m.ID].State == "up"
		ag.mu.Unlock()
		if !up || !briefs[m.ID] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b, ok := askBrief(m, q, cookie); ok {
				mu.Lock()
				out[m.ID] = b
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

func (ag *Agent) find(q, cookie string) []map[string]any {
	items := []map[string]any{}
	q = strings.TrimSpace(q)
	if len(q) < 2 || len(q) > 200 {
		return items
	}
	got := ag.askAll(q, cookie)
	for _, m := range ag.Mods {
		var d struct{ Items []map[string]any }
		if json.Unmarshal(got[m.ID], &d) == nil {
			for _, x := range d.Items {
				x["app"] = m.Name
				items = append(items, x)
			}
		}
	}
	return items
}

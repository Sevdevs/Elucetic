package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// Search passes on what the running apps find, only to Elucetic's own pages, and never asks the Vault.
func TestFindAsksTheRunningApps(t *testing.T) {
	was := askBrief
	defer func() { askBrief = was }()
	asked := make(chan string, 10)
	askBrief = func(a App, q, _ string) (json.RawMessage, bool) {
		asked <- a.ID
		return json.RawMessage(`{"items":[{"title":"server.local","url":"` + a.URL + `#x"}]}`), true
	}
	mods := []App{{ID: "watch", Name: "Watch", URL: "http://127.0.0.1:8795/"}, {ID: "vault", Name: "Vault", URL: "http://127.0.0.1:8780/"}, {ID: "respond", Name: "Respond", URL: "http://127.0.0.1:8775/"}}
	ag := NewAgent(App{ID: "home", dir: t.TempDir()}, mods, Ops{})
	ag.status["watch"], ag.status["vault"], ag.status["respond"] = appState{State: "up"}, appState{State: "up"}, appState{State: "down"}
	items := ag.find("server", "")
	if len(items) != 1 || items[0]["app"] != "Watch" || len(asked) != 1 {
		t.Fatalf("%v, asked %d apps", items, len(asked))
	}
	if n := len(ag.find("s", "")); n != 0 {
		t.Fatalf("one letter found %d things", n)
	}
	srv := httptest.NewServer(ag.Server())
	defer srv.Close()
	for h, want := range map[string]int{"http://127.0.0.1:8795": 200, "http://evil.example": 403, "null": 403} {
		if code, _ := call(t, srv, "GET", "/api/find?q=server", "", map[string]string{"Origin": h}); code != want {
			t.Errorf("%s: %d, want %d", h, code, want)
		}
	}
	if code, _ := call(t, srv, "GET", "/api/find?q=server", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Errorf("a picture on another site: %d", code)
	}
	if code, _ := call(t, srv, "GET", "/api/overview", "", nil); code != 403 {
		t.Errorf("overview without the token: %d", code)
	}
}

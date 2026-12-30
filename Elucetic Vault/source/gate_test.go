package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testGate(t *testing.T, on bool, ask func(string) (*gatePerson, error)) http.Handler {
	t.Helper()
	d := t.TempDir()
	if on {
		_ = os.WriteFile(filepath.Join(d, "accounts.json"), []byte("{}"), 0o600)
	}
	g := newGate(d)
	g.ask = ask
	return g.wrap("http://127.0.0.1:8795/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := signedIn(r)
		_, _ = io.WriteString(w, "inside "+p.Name)
	}))
}

func TestGate(t *testing.T) {
	home := func(c string) (*gatePerson, error) {
		if c == "ann" {
			return &gatePerson{"a", "Ann", "admin", []string{"watch"}}, nil
		}
		if c == "ben" {
			return &gatePerson{"b", "Ben", "junior", []string{"respond"}}, nil
		}
		return nil, nil
	}
	gone := func(string) (*gatePerson, error) { return nil, errors.New("Home is off") }
	for _, c := range []struct {
		name         string
		on           bool
		ask          func(string) (*gatePerson, error)
		method, path string
		cookie       string
		code         int
		body         string
	}{
		{"sign-in is off", false, gone, "GET", "/api/state", "", 200, "inside "},
		{"signed in", true, home, "GET", "/", "ann", 200, "inside Ann"},
		{"a stranger at the page", true, home, "GET", "/", "", 303, ""},
		{"somebody whose job doesn't include it", true, home, "GET", "/", "ben", 403, "doesn't include this app"},
		{"nor its data", true, home, "GET", "/api/state", "ben", 403, "doesn't include this app"},
		{"a made-up cookie", true, home, "GET", "/", "zed", 303, ""},
		{"a stranger at the API", true, home, "POST", "/api/state", "", 403, "sign in"},
		{"the overview's question", true, home, "GET", "/brief", "", 403, "sign in"},
		{"a file of the page", true, home, "GET", "/work.js", "", 403, "sign in"},
		{"is it running", true, gone, "GET", "/healthz", "", 200, "inside "},
		{"what it looks like", true, gone, "GET", "/shell/look.css", "", 200, "inside "},
		{"Home doesn't answer", true, gone, "GET", "/", "ann", 503, "stays locked"},
		{"Home doesn't answer the API", true, gone, "GET", "/api/state", "ann", 403, ""},
		{"an endless cookie", true, gone, "GET", "/api/state", strings.Repeat("x", 5000), 403, ""},
	} {
		r := httptest.NewRequest(c.method, "http://127.0.0.1:8795"+c.path, nil)
		if c.cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
		}
		w := httptest.NewRecorder()
		testGate(t, c.on, c.ask).ServeHTTP(w, r)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s: %d %q", c.name, w.Code, w.Body.String())
		}
		if c.code == 303 && !strings.HasPrefix(w.Header().Get("Location"), homeAddress+"/signin?next=http%3A%2F%2F127.0.0.1%3A8795%2F") {
			t.Errorf("%s: sent to %q", c.name, w.Header().Get("Location"))
		}
	}
}

func TestGateEndsWhatLasts(t *testing.T) {
	in := true
	g := newGate(t.TempDir())
	_ = os.WriteFile(filepath.Join(g.home, "accounts.json"), nil, 0o600)
	g.ask = func(string) (*gatePerson, error) {
		if in {
			return &gatePerson{ID: "a", Apps: []string{"watch"}}, nil
		}
		return nil, nil
	}
	h := g.wrap("http://127.0.0.1:8795/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in = false
		select {
		case <-r.Context().Done():
			_, _ = io.WriteString(w, "ended")
		case <-time.After(20 * time.Second):
		}
	}))
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/output", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "a"})
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, r); w.Body.String() != "ended" {
		t.Error("goes on after signing out")
	}
}

func TestGateIsTheSameEverywhere(t *testing.T) {
	for _, name := range []string{"gate.go", "gate_test.go"} {
		mine, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, app := range []string{"Watch", "Respond", "Console", "Vault"} {
			b, err := os.ReadFile(filepath.Join("..", "..", "Elucetic "+app, "source", name))
			if err == nil && !bytes.Equal(b, mine) {
				t.Errorf("%s in Elucetic %s is another one", name, app)
			}
		}
	}
}

// The mux tidies a path only after the gate let it through, so a way around by "/shell/.." has to end nowhere.
func TestNoWayAroundTheGate(t *testing.T) {
	inner := http.NewServeMux()
	inner.HandleFunc("/shell/x.css", func(w http.ResponseWriter, r *http.Request) {})
	inner.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "secret") })
	g := newGate(t.TempDir())
	_ = os.WriteFile(filepath.Join(g.home, "accounts.json"), nil, 0o600)
	g.ask = func(string) (*gatePerson, error) { return nil, nil }
	h := g.wrap("x", inner)
	for _, p := range []string{"/shell/../api/state", "/shell/%2e%2e/api/state", "/shell//../api/state", "//api/state", "/API/state", "/healthz/../api/state", "/shell/..%2fapi/state"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8795"+p, nil)
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s gets past the gate", p)
		}
	}
}

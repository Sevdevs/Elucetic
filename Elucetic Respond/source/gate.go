package main

// The gate in front of an Elucetic app: only people who are signed in get past it.
// Elucetic Home knows who that is, so the gate asks there. While sign-in is on and
// Home can't be asked, the gate stays shut. This file is the same in Watch, Respond,
// Console and Vault; gate_test.go fails when one differs.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	homeAddress   = "http://127.0.0.1:8760"
	sessionCookie = "elucetic_session"
)

type gatePerson struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Role string   `json:"role"`
	Apps []string `json:"apps"` // the ones their job includes
}

type gateAnswer struct {
	Person *gatePerson `json:"person"`
	at     time.Time
}

type gate struct {
	home string // Elucetic Home's folder
	ask  func(cookie string) (*gatePerson, error)
	mu   sync.Mutex
	kept map[string]gateAnswer
}

func newGate(home string) *gate {
	return &gate{home: home, ask: askHome, kept: map[string]gateAnswer{}}
}

// on: Home makes this file when sign-in is turned on. Not being able to look counts as on.
func (g *gate) on() bool {
	if g.home == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(g.home, "accounts.json"))
	return !errors.Is(err, os.ErrNotExist)
}

var gateClient = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func askHome(cookie string) (*gatePerson, error) {
	r, err := http.NewRequest(http.MethodGet, homeAddress+"/api/session", nil)
	if err != nil {
		return nil, err
	}
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	res, err := gateClient.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var a struct {
		App string `json:"app"`
		gateAnswer
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(http.MaxBytesReader(nil, res.Body, 64<<10)).Decode(&a) != nil || a.App != "home" {
		return nil, errors.New("Elucetic Home gave no answer")
	}
	return a.Person, nil
}

// who asks Home, at most every two seconds for the same person.
func (g *gate) who(cookie string) (*gatePerson, error) {
	if cookie == "" || len(cookie) > 200 {
		return nil, nil
	}
	g.mu.Lock()
	k, ok := g.kept[cookie]
	g.mu.Unlock()
	if ok && time.Since(k.at) < 2*time.Second {
		return k.Person, nil
	}
	p, err := g.ask(cookie)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.kept) > 200 {
		g.kept = map[string]gateAnswer{}
	}
	g.kept[cookie] = gateAnswer{p, time.Now()}
	return p, nil
}

type gateKey struct{}

// signedIn is who sent this request. ok is false while sign-in is off.
func signedIn(r *http.Request) (p gatePerson, ok bool) {
	p, ok = r.Context().Value(gateKey{}).(gatePerson)
	return
}

// open to everybody: whether the app runs, and what the pages look like.
func gateOpen(path string) bool {
	return path == "/healthz" || path == "/favicon.ico" || strings.HasPrefix(path, "/shell/")
}

// appAt says which app this is, by its own address.
var appAt = map[string]string{"8795": "watch", "8775": "respond", "8790": "console", "8780": "vault"}

func (g *gate) wrap(here string, next http.Handler) http.Handler {
	me := ""
	if u, err := url.Parse(here); err == nil {
		me = appAt[u.Port()]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gateOpen(r.URL.Path) || !g.on() {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		cookie := ""
		if c, err := r.Cookie(sessionCookie); err == nil {
			cookie = c.Value
		}
		p, err := g.who(cookie)
		page := r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
		switch {
		case err != nil && page:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>Elucetic</title><body style="font:17px system-ui;max-width:34em;margin:15vh auto;padding:0 20px"><h1 style="font-size:24px">Elucetic can't check who you are</h1><p>Elucetic Home isn't answering, so this app stays locked. Open Elucetic.exe if it isn't running. This page tries again by itself.</p>`))
		case p == nil && page:
			http.Redirect(w, r, homeAddress+"/signin?next="+url.QueryEscape(here), http.StatusSeeOther)
		case p == nil:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden) // the pages load themselves again on this, and then land on the sign-in page
			_, _ = w.Write([]byte(`{"ok":false,"error":"sign in to Elucetic first"}`))
		case !slices.Contains(p.Apps, me) && page:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Elucetic</title><body style="font:17px system-ui;max-width:34em;margin:15vh auto;padding:0 20px"><h1 style="font-size:24px">Your job doesn't include this app</h1><p>An administrator can change what each job may open, in Elucetic Home under Settings, People.</p><p><a href="` + homeAddress + `/">Back to the overview</a></p>`))
		case !slices.Contains(p.Apps, me):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"your job doesn't include this app"}`))
		default:
			ctx, stop := context.WithCancel(context.WithValue(r.Context(), gateKey{}, *p))
			defer stop()
			go g.watch(ctx, cookie, me, stop)
			next.ServeHTTP(w, r.WithContext(ctx))
		}
	})
}

// watch ends a request that lasts, such as the output of a switch, once the person is signed out.
func (g *gate) watch(ctx context.Context, cookie, me string, stop func()) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if p, err := g.who(cookie); err != nil || p == nil || !slices.Contains(p.Apps, me) {
				stop()
				return
			}
		}
	}
}

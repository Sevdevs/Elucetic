package main

// Respond's page and API, on 127.0.0.1 only and with the same checks as the other
// Elucetic apps.

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

const port = 8775

//go:embed page.html
var pageHTML string

type App struct {
	b     *Book
	token string
}

func serve(dir string, ready func(url string)) error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("port %d is in use (is Elucetic Respond already running?): %v", port, err)
	}
	b, err := OpenBook(dir)
	if err != nil {
		return err
	}
	b.homeDir = filepath.Join(filepath.Dir(filepath.Dir(dir)), "Elucetic Home")
	go func() {
		for {
			b.Inbox()
			time.Sleep(2 * time.Second)
		}
	}()
	ready(fmt.Sprintf("http://127.0.0.1:%d/", port))
	srv := &http.Server{Handler: (&App{b: b, token: newToken()}).Server(), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}

func newToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *App) Server() http.Handler {
	mux := http.NewServeMux()
	page := strings.ReplaceAll(pageHTML, "{{TOKEN}}", a.token)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		nonce := newToken()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self' http://127.0.0.1:8760; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = io.WriteString(w, strings.ReplaceAll(page, "{{NONCE}}", nonce))
	})
	serveShell(mux)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://127.0.0.1:8760")
		line, need := a.b.line()
		writeJSON(w, 200, map[string]any{"ok": true, "app": "respond", "version": version, "line": line, "need": need})
	})
	serveBrief(mux, func() any { return a.b.brief(time.Now()) }, a.b.find)
	api := func(method, path string, fn func(r *http.Request, q map[string]string) (any, error)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			site := r.Header.Get("Sec-Fetch-Site")
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(a.token)) != 1 || (site != "" && site != "same-origin" && site != "none") {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Method != method {
				http.Error(w, method+" only", http.StatusMethodNotAllowed)
				return
			}
			q := map[string]string{}
			if method == http.MethodPost {
				if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
					http.Error(w, "JSON only", http.StatusUnsupportedMediaType)
					return
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&q); err != nil {
					writeJSON(w, 400, map[string]any{"ok": false, "error": "bad request"})
					return
				}
			}
			if p, ok := signedIn(r); ok {
				defer a.b.as(p)()
			}
			v, err := fn(r, q)
			if err != nil {
				writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if v == nil {
				v = map[string]any{"ok": true}
			}
			writeJSON(w, 200, v)
		})
	}
	get, post, b := http.MethodGet, http.MethodPost, a.b
	id := func(i *Incident, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "id": i.ID}, nil
	}
	api(get, "/api/state", func(r *http.Request, _ map[string]string) (any, error) { return a.state(), nil })
	api(get, "/api/incident", func(r *http.Request, _ map[string]string) (any, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		i := b.Incidents[r.URL.Query().Get("id")]
		if i == nil {
			return nil, fmt.Errorf("that incident doesn't exist any more")
		}
		at, what := b.due(i)
		return map[string]any{"due": at, "due_for": what, "stage": i.stage(), "incident": i, "broken": i.Intact(), "now": time.Now()}, nil // incidents are replaced, never changed in place
	})
	api(post, "/api/new", func(_ *http.Request, q map[string]string) (any, error) {
		sev, _ := strconv.Atoi(q["sev"])
		return id(b.New(q["title"], q["type"], q["summary"], sev))
	})
	api(post, "/api/practice", func(_ *http.Request, q map[string]string) (any, error) { return id(b.StartPractice(q["id"])) })
	api(post, "/api/set", func(_ *http.Request, q map[string]string) (any, error) {
		return nil, b.Set(q["id"], q["field"], q["value"])
	})
	api(post, "/api/note", func(_ *http.Request, q map[string]string) (any, error) {
		return nil, b.Note(q["id"], q["text"], q["when"])
	})
	api(post, "/api/task", func(_ *http.Request, q map[string]string) (any, error) {
		return nil, b.SetTask(q["id"], q["task"], q["state"])
	})
	api(post, "/api/task/add", func(_ *http.Request, q map[string]string) (any, error) {
		return nil, b.AddTask(q["id"], q["phase"], q["do"])
	})
	api(post, "/api/clue", func(_ *http.Request, q map[string]string) (any, error) {
		return nil, b.Clue(q["id"], q["v"], q["remove"] == "yes")
	})
	api(post, "/api/assign", func(_ *http.Request, q map[string]string) (any, error) { return nil, b.Assign(q["id"], q["to"]) })
	api(post, "/api/stage", func(_ *http.Request, q map[string]string) (any, error) { return nil, b.SetStage(q["id"], q["to"]) })
	api(post, "/api/link", func(_ *http.Request, q map[string]string) (any, error) {
		sev, _ := strconv.Atoi(q["sev"])
		return nil, b.AddLink(q["id"], Link{App: q["app"], Kind: q["kind"], Title: q["title"], URL: q["url"], Sev: sev})
	})
	api(post, "/api/link/remove", func(_ *http.Request, q map[string]string) (any, error) { return nil, b.DropLink(q["id"], q["url"]) })
	api(post, "/api/targets", func(_ *http.Request, q map[string]string) (any, error) {
		if err := b.me().check("targets"); err != nil {
			return nil, err
		}
		return nil, b.SetTargets(q)
	})
	api(post, "/api/status", func(_ *http.Request, q map[string]string) (any, error) { return nil, b.Status(q["id"], q["to"]) })
	api(post, "/api/delete", func(_ *http.Request, q map[string]string) (any, error) { return nil, b.Delete(q["id"]) })
	api(post, "/api/settings", func(_ *http.Request, q map[string]string) (any, error) {
		if err := b.me().check("office"); err != nil {
			return nil, err
		}
		return nil, b.Settings(q["me"], q["home"])
	})
	return guard(newGate(b.homeDir).wrap(fmt.Sprintf("http://127.0.0.1:%d/", port), mux))
}

func (a *App) state() any {
	b := a.b
	b.mu.Lock()
	defer b.mu.Unlock()
	type short struct {
		ID       string    `json:"id"`
		Title    string    `json:"title"`
		Type     string    `json:"type"`
		Sev      int       `json:"sev"`
		Status   string    `json:"status"`
		Practice bool      `json:"practice"`
		Lead     string    `json:"lead"`
		Found    time.Time `json:"found"`
		Last     time.Time `json:"last"`
		Done     int       `json:"done"`
		All      int       `json:"all"`
		Phase    string    `json:"phase"`
		Stage    string    `json:"stage"`
		From     string    `json:"from"`
		Came     time.Time `json:"came"`
		Taken    time.Time `json:"taken"`
		Closed   time.Time `json:"closed"`
		Due      time.Time `json:"due"`
		DueFor   string    `json:"due_for"`
		Outcome  string    `json:"outcome"`
		Alerts   []string  `json:"alerts"`
		Links    int       `json:"links"`
	}
	list := []short{}
	for _, i := range b.Incidents {
		s := short{ID: i.ID, Title: i.Title, Type: i.Type, Sev: i.Sev, Status: i.Status, Practice: i.Practice, Lead: i.Lead, Found: i.Found, All: len(i.Tasks),
			Stage: i.stage(), From: i.From, Came: i.Came, Taken: i.Taken, Closed: i.Closed, Outcome: i.Outcome, Alerts: []string{}, Links: len(i.Links)}
		if s.Came.IsZero() {
			s.Came = i.Found
		}
		s.Due, s.DueFor = b.due(i)
		for _, l := range i.Links {
			if l.App == "watch" {
				s.Alerts = append(s.Alerts, l.URL)
			}
		}
		for _, t := range i.Tasks {
			if t.State != "open" {
				s.Done++
			} else if s.Phase == "" {
				s.Phase = t.Phase
			}
		}
		if n := len(i.Timeline); n > 0 {
			s.Last = i.Timeline[n-1].T
		}
		list = append(list, s)
	}
	sort.Slice(list, func(x, y int) bool {
		if !list[x].Last.Equal(list[y].Last) {
			return list[x].Last.After(list[y].Last)
		}
		return list[x].ID > list[y].ID
	})
	me := b.me()
	return map[string]any{"who": me, "team": b.team(), "can": me.cans(), "targets": b.targets(), "outcomes": outcomes, "version": version, "incidents": list, "me": b.Me, "home": b.Home, "types": b.Play.Types, "practice": b.Play.Practice, "countries": b.Countries, "broken": b.Broken}
}

// guard refuses requests addressed to any other host name (DNS rebinding)
// and sets headers every response gets.
func guard(next http.Handler) http.Handler {
	allowed := map[string]bool{fmt.Sprintf("127.0.0.1:%d", port): true, fmt.Sprintf("localhost:%d", port): true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[r.Host] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

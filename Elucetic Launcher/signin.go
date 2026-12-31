package main

// The web side of signing in: the page, the calls it makes, and what the other
// apps ask. accounts.go holds the rules.

import (
	_ "embed"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

//go:embed signin.html
var signinHTML string

func (ag *Agent) teamDir() string { return filepath.Dir(ag.settingsPath) }

// person is who sent this request. While sign-in is off that is whoever is chosen in the list.
func (ag *Agent) person(r *http.Request) (Person, bool) {
	t := readTeam(ag.teamDir())
	if !ag.acc.On() {
		for _, p := range t.People {
			if p.ID == t.Current {
				return p, true
			}
		}
		return Person{}, false
	}
	if !teamOK(ag.teamDir()) { // never fall back to a list with only an administrator
		return Person{}, false
	}
	return ag.acc.Who(t, cookieOf(r), false)
}

// everyone are the calls that anybody who is signed in may make; each looks itself at what
// it gives to whom. Every other call takes an administrator, so one that is forgotten here
// is locked, not open.
var everyone = map[string]bool{"/api/state": true, "/api/overview": true, "/api/apps/start": true,
	"/api/signin/on":        true, // says that it is on already
	"/api/account/password": true, "/api/account/sure": true, "/api/account/two/start": true, "/api/account/two/finish": true, "/api/account/two/stop": true}

// Who may do what, where backups go and what is put back: for these the password is asked
// again when it was typed more than a few minutes ago.
var sureOnly = map[string]bool{"/api/people": true, "/api/people/password": true, "/api/backup/set": true, "/api/backup/code": true, "/api/backup/restore": true, "/api/remote/set": true}

// These belong to Collect.
var collectOnly = map[string]bool{"/api/drives": true, "/api/collect/local": true, "/api/collect/usb": true}

// mayOpen: is this app part of what this person's job needs? Always, while sign-in is off.
func (ag *Agent) mayOpen(p Person, app string) bool {
	return !ag.acc.On() || slices.Contains(readTeam(ag.teamDir()).apps(p.Role), app)
}

// allowed: may this person make this call? It has answered already when not.
func (ag *Agent) allowed(w http.ResponseWriter, r *http.Request) bool {
	if !ag.acc.On() {
		return true
	}
	p, ok := ag.person(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "sign in first"})
		return false
	}
	if !everyone[r.URL.Path] && !collectOnly[r.URL.Path] && p.Role != "admin" {
		ag.Log("bad", "%s was refused: only an administrator can do that (%s)", p.Name, r.URL.Path)
		writeJSON(w, 422, map[string]any{"ok": false, "error": "only an administrator can do that"})
		return false
	}
	if sureOnly[r.URL.Path] && !ag.acc.Sure(cookieOf(r)) {
		writeJSON(w, 422, map[string]any{"ok": false, "again": true, "error": "type your password again"})
		return false
	}
	if collectOnly[r.URL.Path] && !ag.mayOpen(p, "collect") {
		ag.Log("bad", "%s was refused: their job doesn't include Collect", p.Name)
		writeJSON(w, 422, map[string]any{"ok": false, "error": "your job doesn't include collecting evidence"})
		return false
	}
	return true
}

// next is where to go after signing in: one of our own apps, or Home.
func (ag *Agent) next(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.User != nil || !ag.appOrigins()[u.Scheme+"://"+u.Host] {
		return "/"
	}
	return u.Scheme + "://" + strings.Replace(u.Host, "localhost", "127.0.0.1", 1) + "/"
}

// ours: a browser says where a request comes from. Another website never gets this far.
func ours(r *http.Request, alsoApps bool) bool {
	site, o := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin")
	if site != "" && site != "same-origin" && site != "none" && !(alsoApps && site == "same-site") {
		return false
	}
	return alsoApps || o == "" || o == homeOrigin("127.0.0.1") || o == homeOrigin("localhost")
}

// nameFor gives whoever turns on sign-in the name to sign in with. The first person in the
// list is called You until somebody changes that, and nobody thinks of typing You.
func (ag *Agent) nameFor(p Person, name, pw string) (Person, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = p.Name
	}
	if strings.EqualFold(name, "You") {
		return p, errors.New("type your own name: it is what you sign in with")
	}
	if name == p.Name || p.Role != "admin" || ag.acc.On() { // TurnOn says what is wrong
		return p, nil
	}
	if err := checkPassword(pw, name); err != nil { // before anything is changed
		return p, err
	}
	t := readTeam(ag.teamDir())
	for i := range t.People {
		if t.People[i].ID == p.ID {
			t.People[i].Name = name
		}
	}
	if err := saveTeam(ag.teamDir(), t); err != nil {
		return p, err
	}
	for _, x := range readTeam(ag.teamDir()).People {
		if x.ID == p.ID {
			ag.Log("ok", "%s renamed %s to %s", p.Name, p.Name, x.Name)
			return x, nil
		}
	}
	return p, errors.New("the list of people could not be saved")
}

func (ag *Agent) signinRoutes(mux *http.ServeMux, api func(path, method string, fn func(http.ResponseWriter, *http.Request))) {
	mux.HandleFunc("/signin", func(w http.ResponseWriter, r *http.Request) {
		to := ag.next(r.URL.Query().Get("next"))
		if !strings.HasPrefix(r.Host, "127.0.0.1:") { // the cookie belongs to that name, and so do the apps
			http.Redirect(w, r, homeOrigin("127.0.0.1")+"/signin?"+r.URL.RawQuery, http.StatusSeeOther)
			return
		}
		if _, ok := ag.person(r); ok || !ag.acc.On() {
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
		nonce := newToken()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		_, _ = w.Write([]byte(strings.ReplaceAll(signinHTML, "{{NONCE}}", nonce)))
	})
	open := func(path string, fn func(http.ResponseWriter, *http.Request)) { // for people who aren't signed in yet
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "POST only", http.StatusMethodNotAllowed)
				return
			}
			if !ours(r, false) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fn(w, r)
		})
	}
	open("/api/signin", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name, Password, Code, Fresh, Next string }
		if !readJSON(w, r, &q) {
			return
		}
		if !ag.acc.On() {
			writeJSON(w, 200, map[string]any{"ok": true, "next": ag.next(q.Next)})
			return
		}
		if !teamOK(ag.teamDir()) {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "the list of people (people.json) is damaged or gone. Put a backup of it back"})
			return
		}
		c, p, err := ag.acc.SignInFrom(readTeam(ag.teamDir()), strings.TrimPrefix(cameFrom(r), " from "), q.Name, q.Password, q.Code, q.Fresh)
		switch {
		case errors.Is(err, errNeed2):
			writeJSON(w, 200, map[string]any{"ok": false, "need": "code"})
		case errors.Is(err, errNeedNew):
			writeJSON(w, 200, map[string]any{"ok": false, "need": "fresh"})
		case err != nil:
			who := p.Name // only a name from the list: what was typed may be a password
			if who == "" {
				who = "somebody who isn't in the list"
			}
			ag.Log("bad", "Sign-in failed for %s%s: %v", who, cameFrom(r), err)
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		default:
			setCookie(w, c)
			ag.Log("ok", "%s signed in%s", p.Name, cameFrom(r))
			writeJSON(w, 200, map[string]any{"ok": true, "next": ag.next(q.Next)})
		}
	})
	open("/api/signout", func(w http.ResponseWriter, r *http.Request) {
		if p, ok := ag.person(r); ok && ag.acc.On() {
			ag.Log("info", "%s signed out", p.Name)
		}
		ag.acc.SignOut(cookieOf(r))
		setCookie(w, "")
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	// The other apps ask this for every person they get a request from. Not for pages.
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Origin") != "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		out := map[string]any{"app": "home", "on": ag.acc.On(), "person": nil}
		if p, ok := ag.person(r); ok && ag.acc.On() {
			out["person"] = map[string]any{"id": p.ID, "name": p.Name, "role": p.Role, "apps": readTeam(ag.teamDir()).apps(p.Role)}
		}
		writeJSON(w, 200, out)
	})
	// Every page tells when somebody moves or types, so that a forgotten one signs itself out.
	mux.HandleFunc("/api/active", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !ours(r, true) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ag.acc.Who(readTeam(ag.teamDir()), cookieOf(r), true)
		w.WriteHeader(http.StatusNoContent)
	})

	post := http.MethodPost
	fail := func(w http.ResponseWriter, err error) bool {
		if err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
		}
		return err != nil
	}
	api("/api/signin/on", post, func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name, Password string }
		if !readJSON(w, r, &q) {
			return
		}
		p, ok := ag.person(r)
		if !ok {
			p = Person{}
		}
		p, err := ag.nameFor(p, q.Name, q.Password)
		if fail(w, err) {
			return
		}
		if !teamOK(ag.teamDir()) && !ag.acc.On() { // from now on the list must be there
			if fail(w, saveTeam(ag.teamDir(), readTeam(ag.teamDir()))) {
				return
			}
		}
		c, err := ag.acc.TurnOn(p, q.Password)
		if fail(w, err) {
			return
		}
		setCookie(w, c)
		ag.Log("ok", "%s turned on sign-in", p.Name)
		ag.checkLocks()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	me := func(path string, fn func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string)) {
		api(path, post, func(w http.ResponseWriter, r *http.Request) {
			q := map[string]string{}
			if !readJSON(w, r, &q) {
				return
			}
			p, ok := ag.person(r)
			if !ok || !ag.acc.On() {
				fail(w, errors.New("sign-in is off"))
				return
			}
			fn(w, r, p, q)
		})
	}
	me("/api/signin/off", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		if fail(w, ag.acc.TurnOff(p, q["password"])) {
			return
		}
		setCookie(w, "")
		ag.Log("bad", "%s turned off sign-in", p.Name)
		ag.door.Refresh() // never open without it
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	me("/api/account/password", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		if fail(w, ag.acc.ChangePassword(p, q["old"], q["fresh"], cookieOf(r))) {
			return
		}
		ag.Log("ok", "%s changed their password", p.Name)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	me("/api/account/sure", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		if fail(w, ag.acc.MakeSure(p, q["password"], cookieOf(r))) {
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	me("/api/account/two/start", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		s, err := ag.acc.Start2(p, q["password"], cookieOf(r))
		if fail(w, err) {
			return
		}
		link := func(name string) string {
			return "otpauth://totp/Elucetic:" + url.PathEscape(name) + "?secret=" + s + "&issuer=Elucetic"
		}
		pic, err := qrSVG(link(p.Name))
		if err != nil { // a very long name
			pic, _ = qrSVG(link(p.ID))
		}
		writeJSON(w, 200, map[string]any{"ok": true, "key": s, "qr": pic})
	})
	me("/api/account/two/finish", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		codes, err := ag.acc.Finish2(p, q["code"], cookieOf(r))
		if fail(w, err) {
			return
		}
		ag.Log("ok", "%s turned on two-step sign-in", p.Name)
		writeJSON(w, 200, map[string]any{"ok": true, "codes": codes})
	})
	me("/api/account/two/stop", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		if fail(w, ag.acc.Stop2(p, q["password"])) {
			return
		}
		ag.Log("bad", "%s turned off two-step sign-in", p.Name)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	me("/api/people/password", func(w http.ResponseWriter, r *http.Request, p Person, q map[string]string) {
		if q["id"] == p.ID {
			fail(w, errors.New("change your own under Your account"))
			return
		}
		for _, x := range readTeam(ag.teamDir()).People {
			if x.ID == q["id"] {
				pw, err := ag.acc.Give(x.ID)
				if fail(w, err) {
					return
				}
				ag.Log("ok", "%s gave %s a new password to start with", p.Name, x.Name)
				writeJSON(w, 200, map[string]any{"ok": true, "name": x.Name, "password": pw})
				return
			}
		}
		fail(w, errors.New("save the list first, then make the password"))
	})
}

// newTeam is what changing the list of people may do once sign-in is on.
func (ag *Agent) newTeam(r *http.Request, t *Team) error {
	if !ag.acc.On() {
		return nil
	}
	me, ok := ag.person(r)
	if !ok {
		return errors.New("sign in first")
	}
	mine := false
	for _, p := range t.People {
		if p.ID == me.ID {
			mine = true
			if p.Role != me.Role {
				return errors.New("you can't change your own job: another administrator has to")
			}
		}
	}
	if !mine {
		return errors.New("you can't take yourself off the list")
	}
	old := readTeam(ag.teamDir()).Current
	if t.Current = me.ID; slices.ContainsFunc(t.People, func(p Person) bool { return p.ID == old }) {
		t.Current = old // it means nothing while sign-in is on
	}
	return nil
}

// signinState is what Home's page shows about it.
func (ag *Agent) signinState(me Person) map[string]any {
	out := map[string]any{"on": ag.acc.On()}
	if !ag.acc.On() {
		return out
	}
	out["me"], out["mine"] = me, ag.acc.Standing(me.ID)
	if me.Role == "admin" {
		all := map[string]standing{}
		for _, p := range readTeam(ag.teamDir()).People {
			all[p.ID] = ag.acc.Standing(p.ID)
		}
		ag.mu.Lock()
		locks := map[string]bool{}
		for k, v := range ag.locks {
			locks[k] = v
		}
		ag.mu.Unlock()
		out["people"], out["locks"] = all, locks
	}
	return out
}

var lockClient = &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// checkLocks knocks on every app without a cookie: does it really send strangers away?
func (ag *Agent) checkLocks() {
	if !ag.acc.On() {
		return
	}
	found := map[string]bool{}
	for _, m := range ag.Mods {
		ag.mu.Lock()
		up := ag.status[m.ID].State == "up"
		ag.mu.Unlock()
		if m.tool() || !up {
			continue
		}
		res, err := lockClient.Get(m.URL)
		if err != nil {
			continue
		}
		_ = res.Body.Close()
		found[m.ID] = res.StatusCode == http.StatusSeeOther && strings.HasPrefix(res.Header.Get("Location"), homeOrigin("127.0.0.1")+"/signin") || res.StatusCode == http.StatusServiceUnavailable
	}
	ag.mu.Lock()
	was := ag.locks
	ag.locks = found
	ag.mu.Unlock()
	for id, ok := range found {
		if before, known := was[id]; !ok && (!known || before) {
			ag.Log("bad", "%s lets people in who aren't signed in", id)
		}
	}
}

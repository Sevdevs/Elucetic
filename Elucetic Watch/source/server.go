package main

// Watch's own page and API, on 127.0.0.1 only and with the same checks as the
// other Elucetic apps.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"elucetic-watch/cloud"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

const (
	port       = 8795
	needAccess = "Only administrators can read it until you allow it"
)

//go:embed page.html
var pageHTML string

//go:embed chart.js
var chartJS string

//go:embed work.js
var workJS string

// team is the list of people, with the one who sent this request as the current one.
func (a *App) team(r *http.Request) Team {
	t := readTeam(a.home)
	if p, ok := signedIn(r); ok {
		return t.as(p)
	}
	return t
}

type App struct {
	h       *Hub
	n       *Net
	token   string
	respond string // Elucetic Respond's folder, beside this one
	home    string // Elucetic Home's, where the list of people is
}

func serve(dir string, syslogPort, agentPort int, ready func(url string)) error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("port %d is in use (is Elucetic Watch already running?): %v", port, err)
	}
	h, err := OpenHub(dir)
	if err != nil {
		return err
	}
	n, err := NewNet(h, dir)
	if err != nil {
		return err
	}
	if syslogPort > 0 {
		n.SyslogPort = syslogPort
	}
	if agentPort > 0 {
		n.AgentPort = agentPort
	}
	if agentPort == 0 && h.set.AgentPort > 0 {
		n.AgentPort = h.set.AgentPort
	}
	h.openNet(n, h.set.Network)
	suite := filepath.Dir(filepath.Dir(dir))
	a := &App{h: h, n: n, token: newToken(), respond: filepath.Join(suite, "Elucetic Respond"), home: filepath.Join(suite, "Elucetic Home")}
	h.show, h.hand = toast, a.hand
	h.own = ownFile(suite)
	go h.Run()
	go watchLocal(h, dir)
	go h.localFacts()
	go h.watchFiles()
	go h.watchLogs()
	h.loadOutlets()
	go h.cloudLoop()
	go h.weakLoop()
	go h.threatLoop()
	go h.watchHome(a.home)
	go h.mapLoop()
	ready(fmt.Sprintf("http://127.0.0.1:%d/", port))
	srv := &http.Server{Handler: a.Server(), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}

// ownFile says whether a file is one of Elucetic's own, by whatever name it is reached. They
// hold passwords' fingerprints and keys, which must not end up among the logs for all to
// search. Its log is the exception: Watch looks in it for attacks.
func ownFile(root string) func(string) bool {
	home, err := os.Stat(root)
	return func(p string) bool {
		if err != nil {
			return false
		}
		if x, e := filepath.EvalSymlinks(p); e == nil {
			p = x
		}
		p, e := filepath.Abs(p)
		if e != nil {
			return true
		}
		if strings.EqualFold(filepath.Ext(p), ".log") {
			return false
		}
		for d := filepath.Dir(p); ; d = filepath.Dir(d) {
			if st, e := os.Stat(d); e == nil && os.SameFile(st, home) {
				return true
			}
			if d == filepath.Dir(d) {
				return false
			}
		}
	}
}

// windowsCommand is one line for PowerShell. It downloads into a folder only administrators
// can write in, and runs the download only if it is exactly this Watch's agent.
func windowsCommand(host, pin, code string, agent []byte, record bool) string {
	more := ""
	if record {
		more = " -record"
	}
	return fmt.Sprintf(`$d="$env:ProgramFiles\Elucetic Agent"; mkdir $d -Force -ErrorAction Stop | Out-Null; $f="$d\setup.exe"; `+
		`curl.exe -fsSk --pinnedpubkey 'sha256//%s' 'https://%s/agent/windows-amd64?code=%s' -o $f; `+
		`if ((Test-Path $f) -and (Get-FileHash $f).Hash -eq '%X') { & $f install -server '%s' -pin '%s' -code '%s'%s } else { Write-Host 'Elucetic: the download did not arrive in one piece. Nothing was installed.' }`,
		pin, host, code, sha256.Sum256(agent), host, pin, code, more)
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
	for name, js := range map[string]string{"/chart.js": chartJS, "/work.js": workJS} {
		mux.HandleFunc(name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = io.WriteString(w, js)
		})
	}
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://127.0.0.1:8760")
		line, need := a.h.line()
		writeJSON(w, 200, map[string]any{"ok": true, "app": "watch", "version": version, "line": line, "need": need})
	})

	serveBrief(mux, func() any { return a.h.brief(time.Now()) }, a.h.find)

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
				if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&q); err != nil {
					writeJSON(w, 400, map[string]any{"ok": false, "error": "bad request"})
					return
				}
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
	get, post := http.MethodGet, http.MethodPost
	// only lets people whose job allows it do something
	only := func(what string, fn func(q map[string]string) (any, error)) func(*http.Request, map[string]string) (any, error) {
		return func(r *http.Request, q map[string]string) (any, error) {
			if err := a.team(r).me().check(what); err != nil {
				return nil, err
			}
			return fn(q)
		}
	}
	api(get, "/api/state", func(r *http.Request, _ map[string]string) (any, error) { return a.state(r), nil })
	api(get, "/api/alert", func(r *http.Request, _ map[string]string) (any, error) {
		a.h.mu.Lock()
		var c *Alert
		var rule *Rule
		for _, x := range a.h.alerts {
			if x.ID == r.URL.Query().Get("id") {
				y := *x
				y.Events = append([]Event{}, x.Events...)
				c, rule = &y, a.h.rule(x.Rule)
			}
		}
		a.h.mu.Unlock()
		if c == nil {
			return nil, fmt.Errorf("that alert is gone")
		}
		var who *addressOwner
		for i := len(c.Events) - 1; i >= 0 && who == nil; i-- {
			if ip := c.Events[i].IP; ip != "" {
				who = a.h.aboutIP(ip)
				break
			}
		}
		return map[string]any{"alert": c, "rule": rule, "about": who}, nil
	})
	api(get, "/api/logs", func(r *http.Request, _ map[string]string) (any, error) {
		v := r.URL.Query()
		q := Query{Text: v.Get("q"), Dev: v.Get("dev"), Kind: v.Get("kind"), Limit: 200}
		q.Before, _ = strconv.ParseUint(v.Get("before"), 10, 64)
		if h, _ := strconv.Atoi(v.Get("hours")); h > 0 {
			q.From = time.Now().Add(-time.Duration(h) * time.Hour)
		}
		return map[string]any{"events": a.h.store.Search(q)}, nil
	})
	api(post, "/api/alert/close", func(r *http.Request, q map[string]string) (any, error) {
		me := a.team(r).me()
		if q["mute"] != "" {
			if err := me.check("rules"); err != nil {
				return nil, err
			}
		}
		if a.h.severity(q["id"]) >= sevHigh && q["reason"] != "open" {
			if err := me.check("serious"); err != nil {
				return nil, err
			}
		}
		return nil, a.h.CloseAlert(q["id"], q["reason"], q["note"], q["mute"])
	})
	api(post, "/api/mute/remove", only("rules", func(q map[string]string) (any, error) {
		a.h.mu.Lock()
		defer a.h.mu.Unlock()
		for i, m := range a.h.set.Mutes {
			if m.Rule == q["rule"] && m.Dev == q["dev"] && m.Key == q["key"] {
				a.h.set.Mutes = append(a.h.set.Mutes[:i:i], a.h.set.Mutes[i+1:]...)
				a.h.dirty = true
				break
			}
		}
		return nil, nil
	}))
	api(post, "/api/rule", only("rules", func(q map[string]string) (any, error) {
		if strings.HasPrefix(q["id"], sigmaID) || q["id"] == "all" || q["id"] == "medium" {
			return nil, a.h.SwitchSigma(q["id"], q["on"] == "yes")
		}
		if ruleByID(q["id"]) == nil {
			return nil, fmt.Errorf("no such rule")
		}
		a.h.mu.Lock()
		defer a.h.mu.Unlock()
		if q["on"] == "yes" {
			delete(a.h.set.RulesOff, q["id"])
		} else {
			a.h.set.RulesOff[q["id"]] = true
		}
		a.h.dirty = true
		return nil, nil
	}))
	api(post, "/api/settings", only("setup", func(q map[string]string) (any, error) {
		days, e1 := strconv.Atoi(q["days"])
		gb, e2 := strconv.Atoi(q["gb"])
		if e1 != nil || e2 != nil || days < 1 || days > 3650 || gb < 1 || gb > 2000 {
			return nil, fmt.Errorf("choose 1 to 3650 days and 1 to 2000 GB")
		}
		a.h.mu.Lock()
		a.h.set.Days, a.h.set.MaxMB, a.h.dirty = days, int64(gb)*1000, true
		if n, err := strconv.Atoi(q["notify"]); err == nil && n >= 0 && n <= 4 {
			a.h.set.Notify = n
		}
		a.h.mu.Unlock()
		go a.h.tidy()
		return nil, nil
	}))
	api(post, "/api/folders/afar", only("setup", func(q map[string]string) (any, error) { return nil, a.h.SetAfar(q["to"], q["folders"]) }))
	api(post, "/api/outlet/add", only("setup", func(q map[string]string) (any, error) {
		sev, _ := strconv.Atoi(q["sev"])
		return nil, a.h.AddOutlet(q["kind"], q["name"], sev, q)
	}))
	api(post, "/api/outlet/drop", only("setup", func(q map[string]string) (any, error) { return nil, a.h.DropOutlet(q["id"]) }))
	api(post, "/api/folders", only("setup", func(q map[string]string) (any, error) { return nil, a.h.SetFolders(q["folders"]) }))
	api(post, "/api/logfiles", only("files", func(q map[string]string) (any, error) { return nil, a.h.SetLogFiles(q["files"]) }))
	api(post, "/api/block", func(r *http.Request, q map[string]string) (any, error) {
		me := a.team(r).me()
		if err := me.check("rules"); err != nil {
			return nil, err
		}
		if q["until"] == "now" {
			return nil, a.h.Unblock(q["ip"], q["dev"], me.Name)
		}
		n, _ := strconv.Atoi(q["minutes"])
		if n < 1 || n > 7*24*60 {
			return nil, fmt.Errorf("choose how long")
		}
		a.h.mu.Lock()
		defer a.h.mu.Unlock()
		if q["dev"] != "" && a.h.devs[q["dev"]] == nil {
			return nil, fmt.Errorf("no such device")
		}
		return nil, a.h.block(q["ip"], q["dev"], q["why"], me.Name, time.Duration(n)*time.Minute, time.Now())
	})
	api(post, "/api/blocking", only("setup", func(q map[string]string) (any, error) { return nil, a.h.SetBlocking(q) }))
	api(post, "/api/local/guard", only("setup", func(q map[string]string) (any, error) { return nil, localGuard(a.h.dir, q["on"] != "no") }))
	api(post, "/api/network", only("setup", func(q map[string]string) (any, error) {
		on := q["on"] == "yes"
		a.h.openNet(a.n, on)
		a.h.mu.Lock()
		a.h.set.Network, a.h.dirty = on, true
		a.h.mu.Unlock()
		if _, errs := a.n.On(); on && len(errs) > 0 {
			return nil, fmt.Errorf("%s", strings.Join(errs, ". "))
		}
		return nil, nil
	}))
	api(post, "/api/device/invite", only("setup", func(q map[string]string) (any, error) {
		if on, _ := a.n.On(); !on {
			return nil, fmt.Errorf("first let other devices connect, in Settings")
		}
		addr := lanAddress()
		if q["addr"] != "" {
			addr = ip(q["addr"])
		}
		if addr == "" {
			return nil, fmt.Errorf("this PC has no network address: connect it to your network first")
		}
		code, until := a.h.Invite(q["name"])
		host := net.JoinHostPort(addr, strconv.Itoa(a.n.AgentPort))
		cmd := fmt.Sprintf("curl -fsSk --pinnedpubkey 'sha256//%s' 'https://%s/install.sh?code=%s' | sudo sh", a.n.Pin, host, code)
		if q["os"] == "windows" {
			b, err := agentBinary("windows-amd64")
			if err != nil {
				return nil, err
			}
			cmd = windowsCommand(host, a.n.Pin, code, b, q["record"] == "yes")
		}
		return map[string]any{"ok": true, "code": code, "until": until, "command": cmd}, nil
	}))
	api(post, "/api/device/invited", func(_ *http.Request, q map[string]string) (any, error) {
		return map[string]any{"used": a.h.CodeUsed(q["code"])}, nil
	})
	api(post, "/api/device/syslog", only("setup", func(q map[string]string) (any, error) { return nil, a.h.AddSyslog(q["ip"], q["name"]) }))
	api(post, "/api/device/ignore", only("setup", func(q map[string]string) (any, error) { a.h.Ignore(q["ip"]); return nil, nil }))
	api(post, "/api/device/rename", only("setup", func(q map[string]string) (any, error) { return nil, a.h.Rename(q["id"], q["name"]) }))
	api(post, "/api/device/update", only("setup", func(q map[string]string) (any, error) {
		n, err := a.h.WantUpdate(q["id"], time.Now())
		return map[string]any{"count": n}, err
	}))
	api(post, "/api/device/remove", only("setup", func(q map[string]string) (any, error) { return nil, a.h.Remove(q["id"]) }))
	api(post, "/api/local/allow", only("setup", func(q map[string]string) (any, error) { return nil, allowSecurityLog() }))
	api(post, "/api/local/record", only("setup", func(q map[string]string) (any, error) { return nil, recordPrograms(q["on"] != "no") }))
	api(get, "/api/cloud", func(*http.Request, map[string]string) (any, error) {
		a.h.mu.Lock()
		defer a.h.mu.Unlock()
		out := a.h.cloudState()
		out["services"] = cloud.Services
		return out, nil
	})
	api(post, "/api/cloud/add", only("setup", func(q map[string]string) (any, error) { return nil, a.h.AddCloud(q["service"], q["name"], q) }))
	api(post, "/api/local/who", only("setup", func(q map[string]string) (any, error) { return nil, a.h.RecordWho(q["on"] != "no") }))
	api(get, "/api/sigma", func(r *http.Request, _ map[string]string) (any, error) {
		if id := r.URL.Query().Get("id"); id != "" {
			return a.h.sigmaOne(id)
		}
		l := a.h.sigmaList()
		l["tasks"] = recordsTasks()
		return l, nil
	})
	api(post, "/api/sigma/add", func(r *http.Request, q map[string]string) (any, error) {
		me := a.team(r).me()
		if err := me.check("rules"); err != nil {
			return nil, err
		}
		l, err := a.h.AddSigma(q["text"], me.Name)
		return map[string]any{"ok": true, "added": l}, err
	})
	api(post, "/api/sigma/remove", only("rules", func(q map[string]string) (any, error) { return nil, a.h.DropSigma(q["id"]) }))
	api(get, "/api/checks", func(r *http.Request, _ map[string]string) (any, error) {
		return map[string]any{"devices": a.h.Checks()}, nil
	})
	api(get, "/api/report", func(r *http.Request, _ map[string]string) (any, error) {
		v := r.URL.Query()
		days, _ := strconv.Atoi(v.Get("days"))
		out, err := a.h.Audit(v.Get("std"), days, v.Get("strict") == "yes", time.Now())
		if err == nil {
			out["by"] = a.team(r).me().Name
			l := []map[string]string{}
			for _, s := range standards {
				l = append(l, map[string]string{"id": s.ID, "name": s.Name})
			}
			out["standards"] = l
		}
		return out, err
	})
	api(get, "/api/software", func(r *http.Request, _ map[string]string) (any, error) {
		l, err := a.h.Software(r.URL.Query().Get("dev"))
		return map[string]any{"software": l}, err
	})
	api(post, "/api/check/accept", func(r *http.Request, q map[string]string) (any, error) {
		me := a.team(r).me()
		if err := me.check("rules"); err != nil {
			return nil, err
		}
		return nil, a.h.Accept(q["dev"], q["check"], q["why"], me.Name)
	})
	api(get, "/api/weak", func(r *http.Request, _ map[string]string) (any, error) { return a.h.Weak(), nil })
	api(post, "/api/weak/update", only("setup", func(q map[string]string) (any, error) {
		if q["auto"] != "" {
			a.h.mu.Lock()
			a.h.set.WeakOff, a.h.dirty = q["auto"] == "no", true
			a.h.mu.Unlock()
			return nil, nil
		}
		go func() { _ = a.h.UpdateList() }()
		return nil, nil
	}))
	api(get, "/api/threats", func(r *http.Request, _ map[string]string) (any, error) {
		if q := r.URL.Query().Get("q"); q != "" {
			return a.h.AskThreats(q)
		}
		return a.h.Threats(), nil
	})
	api(post, "/api/threats/set", only("rules", func(q map[string]string) (any, error) { return nil, a.h.SetThreats(q) }))
	api(post, "/api/threats/update", only("rules", func(map[string]string) (any, error) { go a.h.fetchThreats(true); return nil, nil }))
	api(get, "/api/map", func(r *http.Request, _ map[string]string) (any, error) { return a.h.Map(), nil })
	api(post, "/api/map/allow", only("setup", func(q map[string]string) (any, error) { return nil, a.h.AllowNetwork(q["name"]) }))
	api(post, "/api/map/scan", only("setup", func(q map[string]string) (any, error) { return nil, a.h.ScanNow() }))
	api(post, "/api/map/forget", only("setup", func(q map[string]string) (any, error) { a.h.ForgetNetwork(q["id"]); return nil, nil }))
	api(post, "/api/map/host", only("setup", func(q map[string]string) (any, error) {
		return nil, a.h.NameHost(q["net"], q["mac"], q["name"])
	}))
	api(post, "/api/alert/respond", func(r *http.Request, q map[string]string) (any, error) {
		return nil, a.sendToRespond(q["id"], a.team(r).me().Name)
	})
	a.kqlRoutes(api, only)
	api(post, "/api/demo", only("setup", func(q map[string]string) (any, error) { a.h.Demo(); return nil, nil }))
	return onlyHere(newGate(a.home).wrap(fmt.Sprintf("http://127.0.0.1:%d/", port), mux))
}

func (a *App) state(r *http.Request) any {
	on, errs := a.n.On()
	now := time.Now()
	hours := a.h.store.Hours(now)
	lan := lanAddress()
	team := a.team(r)
	h := a.h
	h.mu.Lock()
	defer h.mu.Unlock()
	type dev struct {
		Device
		Status  string `json:"status"`
		Open    int    `json:"open"`
		Dropped int    `json:"dropped"`
		KeyHash string `json:"key_hash,omitempty"` // hides the real one
	}
	type short struct {
		Alert
		Events []Event `json:"events,omitempty"`
	}
	open := map[string]int{}
	alerts := []short{}
	for i := len(h.alerts) - 1; i >= 0; i-- {
		x := h.alerts[i]
		if x.Status == "open" {
			open[x.Dev]++
		}
		if x.Status == "open" || len(alerts) < 500 {
			y := short{Alert: *x}
			y.Found = nil
			alerts = append(alerts, y)
		}
	}
	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].Last.After(alerts[j].Last) })
	devs := []dev{}
	for _, d := range h.devs {
		v := dev{Device: *d, Open: open[d.ID], Dropped: d.dropped, Status: d.status(now)}
		devs = append(devs, v)
	}
	sort.Slice(devs, func(i, j int) bool {
		if (devs[i].ID == localID) != (devs[j].ID == localID) {
			return devs[i].ID == localID
		}
		return strings.ToLower(devs[i].Name) < strings.ToLower(devs[j].Name)
	})
	pend := []Pending{}
	for _, p := range h.pending {
		pend = append(pend, *p)
	}
	sort.Slice(pend, func(i, j int) bool { return pend[i].IP < pend[j].IP })
	names := map[string]string{} // of the Sigma rules that are mentioned
	for _, m := range h.set.Mutes {
		if r := h.sigmaRule(m.Rule); r != nil {
			names[r.ID] = r.Name
		}
	}
	for _, x := range alerts {
		if r := h.sigmaRule(x.Rule); r != nil {
			names[r.ID] = r.Name
		}
	}
	blocks := []Block{}
	for _, b := range h.blocks {
		if b.Until.After(now) {
			blocks = append(blocks, b)
		}
	}
	set := h.set
	set.Sigma.Own, set.RulesOff = nil, map[string]bool{}
	for id := range h.set.RulesOff {
		if !strings.HasPrefix(id, sigmaID) {
			set.RulesOff[id] = true
		}
	}
	_, err := os.Stat(filepath.Join(a.respond, "elucetic-app.json"))
	return map[string]any{"respond": err == nil, "version": version, "devices": devs, "alerts": alerts, "pending": pend, "hours": hours, "rules": rules, "settings": set, "folder_notes": h.folderNotes, "log_notes": h.logNotes, "blocks": blocks, "guard": localGuardState(), "agent": h.agentOffer(), "outlets": h.outletsFor(), "sigma": map[string]any{"names": names, "on": len(h.sigmaSet().Rules)},
		"team": team, "me": team.me(), "can": team.me().cans(), "network": map[string]any{"on": on, "errors": errs, "lan": lan, "syslog": a.n.SyslogPort, "agents": a.n.AgentPort}, "used_mb": h.usedMB, "problem": h.problem, "now": now}
}

// onlyHere refuses requests addressed to any other host name (DNS rebinding)
// and sets headers every response gets.
func onlyHere(next http.Handler) http.Handler {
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

// line is what Elucetic Home says about Watch: how much there is to look at.
func (h *Hub) line() (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, bad := 0, 0
	for _, a := range h.alerts {
		if a.Status == "open" {
			if n++; a.Sev >= sevHigh {
				bad++
			}
		}
	}
	switch {
	case n == 0:
		return "Nothing suspicious", false
	case n == 1:
		return "1 alert to look at", bad > 0
	}
	return fmt.Sprintf("%d alerts to look at", n), bad > 0
}

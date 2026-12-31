package main

// The hub: every event passes through Ingest, which keeps it, runs the rules
// and raises alerts. It also knows the devices and the settings.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"elucetic-watch/sigma"
	"elucetic-watch/threat"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	localID   = "local"
	demoID    = "demo"
	silentFor = 5 * time.Minute
	perSecond = 1000 // events a second one device may send, on average
)

type Health struct {
	CPU    int    `json:"cpu"`  // percent
	Mem    int    `json:"mem"`  // percent
	Disk   int    `json:"disk"` // percent of the main disk
	Uptime int64  `json:"uptime"`
	OS     string `json:"os,omitempty"`
}

// Source is one log on a device, and whether Watch can read it.
type Source struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Note string `json:"note,omitempty"`
}

type Device struct {
	ID      string               `json:"id"`
	Name    string               `json:"name"`
	Kind    string               `json:"kind"` // local, agent, syslog, cloud, demo
	IP      string               `json:"ip,omitempty"`
	KeyHash string               `json:"key_hash,omitempty"`
	Added   time.Time            `json:"added"`
	Last    time.Time            `json:"last"`
	Count   uint64               `json:"count"`
	Health  *Health              `json:"health,omitempty"`
	Sources []Source             `json:"sources,omitempty"`
	Agent   *AgentInfo           `json:"agent,omitempty"`
	Logs    map[string]time.Time `json:"logs,omitempty"` // when each kind of log for the Sigma rules was last heard of

	dropped int
	tokens  float64
	filled  time.Time
	silent  bool
}

type Alert struct {
	ID     string    `json:"id"`
	Rule   string    `json:"rule"`
	Dev    string    `json:"dev"`
	Key    string    `json:"key"`
	Title  string    `json:"title"`
	Sev    int       `json:"sev"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Status string    `json:"status"` // open, closed
	Reason string    `json:"reason,omitempty"`
	Note   string    `json:"note,omitempty"`
	Closed time.Time `json:"closed"`
	Events []Event   `json:"events"`          // the first few and the latest
	Sent   bool      `json:"sent,omitempty"`  // handed over to Elucetic Respond
	Found  *Found    `json:"found,omitempty"` // the rows a person's own rule found
}

type alertKey struct{ rule, dev, key string }

type Mute struct {
	Rule string `json:"rule"`
	Dev  string `json:"dev"`
	Key  string `json:"key,omitempty"` // empty: everything from this rule on the device
}

type Settings struct {
	Network   bool                `json:"network"`              // accept logs from other devices
	AgentPort int                 `json:"agent_port,omitempty"` // where the agents were told to come
	Days      int                 `json:"days"`
	MaxMB     int64               `json:"max_mb"`
	RulesOff  map[string]bool     `json:"rules_off"`
	Mutes     []Mute              `json:"mutes"`
	Ignored   []string            `json:"ignored"` // addresses that were turned away
	Notify    int                 `json:"notify"`  // Windows notification from this severity on; 0: never
	Searches  []Search            `json:"searches"`
	Custom    []Custom            `json:"custom"`
	Autos     []Auto              `json:"autos"`
	Boards    []Board             `json:"boards"`
	Accepted  []Accepted          `json:"accepted"`
	LogFiles  []string            `json:"log_files,omitempty"` // to read on this PC, such as those of a web server
	Block     BlockSet            `json:"block"`
	Folders   []string            `json:"folders,omitempty"` // to watch on this PC
	Afar      map[string][]string `json:"afar,omitempty"`    // folders on other computers: by device, or for all with "windows" or "linux"
	WhoFor    []string            `json:"who_for,omitempty"` // of these Windows writes down who changes them
	Sigma     SigmaSet            `json:"sigma"`
	Threats   ThreatSet           `json:"threats"`
	WeakOff   bool                `json:"weak_off,omitempty"` // don't download the list of known weaknesses
}

// Pending is an address that sends syslog but was not added yet. Nothing it
// sends is kept, except one line to recognise it by.
type Pending struct {
	IP     string    `json:"ip"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Sample string    `json:"sample"`
}

type invite struct {
	name    string
	expires time.Time
	id      string // the device that used it
}

type Hub struct {
	own         func(path string) bool // one of Elucetic's own files (server.go)
	written     map[string]bool        // scripts that PowerShell wrote itself, see ownCode
	outlets     []*Outlet
	outletBad   string
	threats     threats
	mu          sync.Mutex
	dir         string
	store       *Store
	det         *Detector
	devs        map[string]*Device
	alerts      []*Alert            // oldest first
	open        map[alertKey]*Alert // the open ones; nil after a change that needs it made again
	set         Settings
	facts       map[string]*record // what each device looks like from the inside
	pending     map[string]*Pending
	invites     map[string]*invite
	started     time.Time
	dirty       bool // something changed that must not be lost: saved within two seconds
	counted     bool // only counters and times changed: saved every half minute
	savedAt     time.Time
	saving      sync.Mutex
	usedMB      int64
	problem     string
	nets        []*Network
	mapped      mapState
	weak        weaknesses
	sigma       sigmaPart
	blocks      []Block
	logNotes    map[string]string
	clouds      []*Account
	cloudBad    string
	who         map[string]map[string]whoDid // by device and path: who changed a file just now
	folderNotes map[string]string            // what keeps a folder from being watched
	asking      chan struct{}                // searches of people that run now
	checking    chan struct{}                // and those of rules: people can't keep them waiting
	asker       map[string]chan struct{}     // and how many each person has
	notes       []note
	told        time.Time
	show        func(title, text, link string)
	hand        func(a *Alert, owner string) error // gives an alert to Respond
}

type saved struct {
	Devices []*Device  `json:"devices"`
	Alerts  []*Alert   `json:"alerts"`
	Set     Settings   `json:"settings"`
	Nets    []*Network `json:"networks"`
	Blocks  []Block    `json:"blocks"`
}

func OpenHub(dir string) (*Hub, error) {
	st, err := OpenStore(filepath.Join(dir, "events"))
	if err != nil {
		return nil, err
	}
	h := &Hub{dir: dir, store: st, det: NewDetector(), devs: map[string]*Device{}, pending: map[string]*Pending{},
		invites: map[string]*invite{}, started: time.Now(), set: Settings{Days: 30, MaxMB: 5000, Notify: sevHigh}, asking: make(chan struct{}, 4), checking: make(chan struct{}, 1), asker: map[string]chan struct{}{}}
	b, err := os.ReadFile(filepath.Join(dir, "watch.json"))
	if err == nil {
		s := saved{Set: h.set}
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, errors.New("watch.json is damaged: " + err.Error())
		}
		h.set, h.alerts, h.nets, h.blocks = s.Set, s.Alerts, s.Nets, s.Blocks
		for _, d := range s.Devices {
			h.devs[d.ID] = d
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if h.set.RulesOff == nil {
		h.set.RulesOff = map[string]bool{}
	}
	if h.devs[localID] == nil {
		h.devs[localID] = &Device{ID: localID, Name: "This PC", Kind: "local", Added: time.Now()}
	}
	h.loadFacts()
	// Refill the rules' short memory, so a restart doesn't hide an attack in progress.
	for _, e := range st.Recent(time.Now().Add(-30 * time.Minute)) {
		for _, r := range rules {
			if r.check != nil {
				r.check(h.det, &e)
			}
		}
	}
	h.weak.feed, h.weak.rest = nvdFeed, 6*time.Second
	h.threats.known, h.threats.at, h.threats.errs, h.threats.tried = map[string]*threat.Known{}, map[string]time.Time{}, map[string]string{}, map[string]time.Time{}
	return h, nil
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newSecret(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func hashKey(k string) string { s := sha256.Sum256([]byte(k)); return hex.EncodeToString(s[:]) }

// Ingest takes events from one device.
func (h *Hub) Ingest(dev string, evs []Event) {
	h.mu.Lock()
	d := h.devs[dev]
	if d == nil {
		h.mu.Unlock()
		return
	}
	set, kind, bad := h.sigmaSet(), d.Kind, h.threats.set.Load()
	h.mu.Unlock()
	looked := make([][]*sigma.Rule, len(evs))
	seen := map[string]bool{}
	for i := range evs {
		var logs []string
		looked[i], logs = sigmaLook(set, kind, &evs[i])
		evs[i].known = threatLook(bad, &evs[i])
		for _, l := range logs {
			seen[l] = true
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.devs[dev] != d { // removed in the meantime
		return
	}
	if d.Logs == nil {
		d.Logs = map[string]time.Time{}
	}
	for l := range seen {
		d.Logs[l] = time.Now()
	}
	now := time.Now()
	if d.Kind == "syslog" { // agents wait and send again; syslog can flood
		if d.filled.IsZero() {
			d.tokens = perSecond * 10
		} else {
			d.tokens = min(perSecond*10, d.tokens+now.Sub(d.filled).Seconds()*perSecond)
		}
		d.filled = now
	}
	for i := range evs {
		e := &evs[i]
		if d.Kind == "syslog" {
			if d.tokens < 1 {
				d.dropped++
				continue
			}
			d.tokens--
		}
		e.Dev = dev
		h.whoSays(e)
		h.whoWas(e)
		found := looked[i]
		type own struct {
			r   *Rule
			hit *Hit
		}
		var hits []own
		for _, r := range rules {
			if r.check == nil {
				continue
			}
			if hit := r.check(h.det, e); hit != nil && !h.set.RulesOff[r.ID] {
				hits = append(hits, own{r, hit})
			}
		}
		if e.known != nil {
			if e.F == nil {
				e.F = map[string]string{}
			}
			e.F["threat"] = clean(e.known.what+": "+listNames(e.known.on), 600)
		}
		if len(found) > 0 {
			e.mark(found)
		} else if e.extra && len(hits) == 0 { // only read for the rules, and none is about it
			continue
		} else if len(hits) == 0 && e.known == nil && h.ownCode(e) {
			continue
		}
		if !h.store.Add(e) {
			if r := ruleByID("flood"); !h.set.RulesOff[r.ID] && e.Src != "Watch" {
				h.raise(r, &Hit{Key: "flood", Title: d.Name + " sends so much that not all of it is kept"}, e)
			}
		}
		d.Count++
		worst := 0
		for _, x := range hits {
			h.raise(x.r, x.hit, e)
			worst = max(worst, x.r.Sev, x.hit.Sev)
		}
		// Watch's own rules explain better: then only something more serious is news.
		if len(found) > 0 && found[0].Level > worst {
			h.raiseSigma(found, e)
		}
	}
	d.Last = now
	h.counted = true
}

func (h *Hub) muted(rule, dev, key string) bool {
	for _, m := range h.set.Mutes {
		if m.Rule == rule && m.Dev == dev && (m.Key == "" || m.Key == key) {
			return true
		}
	}
	return false
}

// raise opens an alert, or adds to the open one about the same thing.
const (
	mostAlerts = 5000
	mostAlike  = 200 // open alerts of one rule on one device
)

// forgetOne makes room: the oldest closed alert goes first, then the least serious open
// one of the device that has the most. So a flood only ever pushes out itself.
func (h *Hub) forgetOne() {
	gone, per := -1, map[string]int{}
	for i, x := range h.alerts {
		if x.Status == "closed" {
			gone = i
			break
		}
		per[x.Dev]++
	}
	if gone < 0 {
		most := h.alerts[0].Dev
		for d, n := range per {
			if n > per[most] {
				most = d
			}
		}
		for i, x := range h.alerts {
			if x.Dev == most && (gone < 0 || x.Sev < h.alerts[gone].Sev) {
				gone = i
			}
		}
	}
	h.alerts = append(h.alerts[:gone:gone], h.alerts[gone+1:]...)
	h.open = nil
}

func (h *Hub) raise(r *Rule, hit *Hit, e *Event) {
	if h.muted(r.ID, e.Dev, hit.Key) {
		return
	}
	sev := hit.Sev
	if sev == 0 {
		sev = r.Sev
	}
	h.dirty = true
	if h.open == nil {
		h.open = map[alertKey]*Alert{}
		for _, a := range h.alerts { // the newest wins, when there are two
			if a.Status == "open" {
				h.open[alertKey{a.Rule, a.Dev, a.Key}] = a
			}
		}
	}
	key := alertKey{r.ID, e.Dev, hit.Key}
	if a := h.open[key]; a != nil && a.Status == "open" {
		a.Count++
		if e.T.After(a.Last) {
			a.Last = e.T
		}
		if sev > a.Sev {
			was := a.Sev
			a.Sev, a.Title = sev, hit.Title
			h.sendFor(a, was, time.Now()) // it got worse
		}
		if a.Events = append(a.Events, *e); len(a.Events) > 25 {
			a.Events = append(a.Events[:10:10], a.Events[11:]...)
		}
		return
	}
	// Thousands of alerts of one kind from one device would push real ones off the list.
	n, last := 0, (*Alert)(nil)
	for _, x := range h.alerts {
		if x.Status == "open" && x.Rule == r.ID && x.Dev == e.Dev {
			n, last = n+1, x
		}
	}
	if n >= mostAlike {
		if last.Count++; last.Count == 2 || last.Key != "many" {
			last.Key, last.Title = "many", clean(last.Title, 160)+", and many more like it"
			h.open = nil
		}
		if e.T.After(last.Last) {
			last.Last = e.T
		}
		if last.Events = append(last.Events, *e); len(last.Events) > 25 {
			last.Events = append(last.Events[:10:10], last.Events[11:]...)
		}
		return
	}
	a := &Alert{ID: newID(), Rule: r.ID, Dev: e.Dev, Key: hit.Key, Title: clean(hit.Title, 200), Sev: sev, Count: 1, First: e.T, Last: e.T, Status: "open"}
	// The failures that led up to a login belong in its alert.
	spread := r.ID == "many-from" // from everywhere, at one account
	if spread || r.ID == "break-in" || r.ID == "brute-force" || r.ID == "slow-guess" || r.ID == "spray" {
		for _, p := range h.store.SearchMemory(Query{Dev: e.Dev, Kind: kLoginFail, From: e.T.Add(-15 * time.Minute), Before: e.ID, Limit: 60}) {
			if (!spread && e.IP != "" && p.IP == e.IP) || ((spread || e.IP == "") && strings.EqualFold(p.User, e.User)) {
				if a.Events = append(a.Events, p); len(a.Events) == 9 {
					break
				}
			}
		}
		sort.Slice(a.Events, func(i, j int) bool { return a.Events[i].ID < a.Events[j].ID })
		if len(a.Events) > 0 {
			a.First = a.Events[0].T
		}
	}
	a.Events = append(a.Events, *e)
	h.alerts = append(h.alerts, a)
	h.open[key] = a
	h.after(a)
	if len(h.alerts) > mostAlerts {
		h.forgetOne()
	}
}

// ---- devices -------------------------------------------------------------------

func privateIP(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast())
}

// Syslog takes one message from an address. Unknown addresses wait for approval.
func (h *Hub) Syslog(addr, raw string) {
	h.mu.Lock()
	var dev string
	for _, d := range h.devs {
		if d.Kind == "syslog" && d.IP == addr {
			dev = d.ID
		}
	}
	if dev == "" {
		defer h.mu.Unlock()
		for _, x := range h.set.Ignored {
			if x == addr {
				return
			}
		}
		p := h.pending[addr]
		if p == nil {
			if len(h.pending) >= 100 { // made-up senders mustn't keep a real one out: the one that was quiet longest goes
				var old *Pending
				for _, x := range h.pending {
					if old == nil || x.Last.Before(old.Last) {
						old = x
					}
				}
				delete(h.pending, old.IP)
			}
			p = &Pending{IP: addr, First: time.Now()}
			h.pending[addr] = p
		}
		p.Count++
		p.Last, p.Sample = time.Now(), clean(raw, 200)
		return
	}
	h.mu.Unlock()
	h.Ingest(dev, []Event{parseSyslog(raw, time.Now())})
}

func (h *Hub) AddSyslog(addr, name string) error {
	addr, name = ip(addr), clean(name, 60)
	if addr == "" || !privateIP(addr) {
		return errors.New("enter the device's address on your own network, such as 192.168.1.1")
	}
	if name == "" {
		name = addr
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, d := range h.devs {
		if d.Kind == "syslog" && d.IP == addr {
			return errors.New(addr + " is already added as " + d.Name)
		}
	}
	keep := h.set.Ignored[:0]
	for _, x := range h.set.Ignored {
		if x != addr {
			keep = append(keep, x)
		}
	}
	h.set.Ignored = keep
	delete(h.pending, addr)
	d := &Device{ID: newID(), Name: name, Kind: "syslog", IP: addr, Added: time.Now()}
	h.devs[d.ID] = d
	h.dirty = true
	return nil
}

func (h *Hub) Ignore(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending[addr] != nil && len(h.set.Ignored) < 1000 {
		delete(h.pending, addr)
		h.set.Ignored = append(h.set.Ignored, addr)
		h.dirty = true
	}
}

func (h *Hub) Rename(id, name string) error {
	name = clean(name, 60)
	h.mu.Lock()
	defer h.mu.Unlock()
	if d := h.devs[id]; d != nil && name != "" {
		d.Name, h.dirty = name, true
		return nil
	}
	return errors.New("enter a name")
}

// Remove forgets a device and closes its alerts. Its key stops working at once.
func (h *Hub) Remove(id string) error {
	if id == localID {
		return errors.New("this PC can't be removed")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.devs[id]
	if d == nil {
		return errors.New("no such device")
	}
	if d.Kind == "cloud" {
		if err := h.dropCloud(id); err != nil {
			return err
		}
	}
	delete(h.devs, id)
	delete(h.facts, id)
	delete(h.set.Afar, id)
	_ = os.Remove(h.factsFile(id))
	_ = os.Remove(filepath.Join(h.dir, "facts", id+".weak"))
	h.set.Accepted = slices.DeleteFunc(h.set.Accepted, func(a Accepted) bool { return a.Dev == id })
	if d.Kind == "demo" {
		h.store.Forget(id)
	}
	keep := h.alerts[:0:0]
	for _, a := range h.alerts {
		if a.Dev == id {
			if d.Kind == "demo" {
				continue
			}
			if a.Status == "open" {
				a.Status, a.Reason, a.Closed = "closed", "device removed", time.Now()
			}
		}
		keep = append(keep, a)
	}
	h.alerts, h.dirty, h.open = keep, true, nil
	return nil
}

// Invite makes a one-time code for a new agent. It is only kept in memory.
func (h *Hub) Invite(name string) (code string, until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, v := range h.invites {
		if time.Now().After(v.expires) {
			delete(h.invites, k)
		}
	}
	code, until = newSecret(15), time.Now().Add(30*time.Minute)
	h.invites[code] = &invite{name: clean(name, 60), expires: until}
	return
}

func (h *Hub) invited(code string) *invite {
	for k, v := range h.invites {
		if subtle.ConstantTimeCompare([]byte(k), []byte(code)) == 1 && time.Now().Before(v.expires) && v.id == "" {
			return v
		}
	}
	return nil
}

func (h *Hub) CodeOK(code string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.invited(code) != nil
}

func (h *Hub) CodeUsed(code string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.invites[code] != nil && h.invites[code].id != ""
}

func (h *Hub) Enrol(code, host, addr string) (id, key string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v := h.invited(code)
	if v == nil {
		return "", "", errors.New("this code is wrong, used or too old: make a new one in Watch")
	}
	name := v.name
	if name == "" {
		name = clean(host, 60)
	}
	if name == "" {
		name = addr
	}
	id, key = newID(), newSecret(30)
	v.id = id
	h.devs[id] = &Device{ID: id, Name: name, Kind: "agent", IP: addr, KeyHash: hashKey(key), Added: time.Now(), Last: time.Now()}
	h.dirty = true
	return
}

func (h *Hub) AgentOK(id, key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.devs[id]
	return d != nil && d.Kind == "agent" && subtle.ConstantTimeCompare([]byte(d.KeyHash), []byte(hashKey(key))) == 1
}

// Report records how a device is doing.
func (h *Hub) Report(id, addr string, hl *Health, src []Source) {
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.devs[id]
	if d == nil {
		return
	}
	d.Last, h.counted = time.Now(), true
	if addr != "" {
		d.IP = addr
	}
	if hl != nil {
		hl.OS = clean(hl.OS, 80)
		d.Health = hl
	}
	if src != nil {
		if len(src) > 30 {
			src = src[:30]
		}
		for i := range src {
			src[i].Name, src[i].Note = clean(src[i].Name, 60), clean(src[i].Note, 200)
		}
		d.Sources = src
	}
	if d.silent { // it is back: the alert about it explains itself
		d.silent = false
		for _, a := range h.alerts {
			if a.Rule == "silent" && a.Dev == id && a.Status == "open" {
				a.Status, a.Reason, a.Closed = "closed", "reporting again", time.Now()
				h.open, h.dirty = nil, true
			}
		}
	}
}

// Tick runs every few seconds: silent devices, saving, tidying.
func (h *Hub) Tick(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, d := range h.devs {
		since := d.Last
		if h.started.After(since) { // Watch itself was off: give agents time to come back
			since = h.started
		}
		if (d.Kind == "agent" && now.Sub(since) > silentFor || d.Kind == "cloud" && now.Sub(since) > 30*time.Minute) && !d.silent {
			d.silent = true
			if r := ruleByID("silent"); !h.set.RulesOff[r.ID] {
				h.raise(r, &Hit{Key: "silent", Title: d.Name + " stopped reporting"},
					&Event{T: d.Last, Dev: d.ID, Src: "Watch", Kind: kOther, Msg: "Last heard from " + d.Name + " at this time"})
			}
		}
	}
	h.det.forget(now.Add(-time.Hour))
}

// Save writes what changed. The lists are put together while everything waits,
// which is quick; writing them to the disk happens while events keep coming in.
func (h *Hub) Save() {
	h.saving.Lock()
	defer h.saving.Unlock()
	err := h.store.Flush()
	h.mu.Lock()
	var b []byte
	due := h.dirty || (h.counted && time.Since(h.savedAt) >= 30*time.Second)
	if due {
		s := saved{Alerts: []*Alert{}, Set: h.set, Nets: h.nets, Blocks: h.blocks}
		for _, d := range h.devs {
			if d.Kind != "demo" {
				s.Devices = append(s.Devices, d)
			}
		}
		for _, a := range h.alerts {
			if a.Dev != demoID {
				s.Alerts = append(s.Alerts, a)
			}
		}
		b, _ = json.Marshal(s)
		h.dirty, h.counted = false, false
	}
	h.mu.Unlock()
	failed := false
	if due {
		if e := writeBytes(filepath.Join(h.dir, "watch.json"), b); e != nil {
			err, failed = e, true
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if failed {
		h.dirty = true
	} else if due {
		h.savedAt = time.Now()
	}
	h.problem = ""
	if err != nil {
		h.problem = "Watch can't save to its folder: " + err.Error()
	}
}

// Run does the regular work until the program ends.
func (h *Hub) Run() {
	h.tidy()
	go func() {
		n := 0
		for {
			time.Sleep(3 * time.Second)
			h.runCustom(time.Now())
			h.tell()
			h.sendOutlets(time.Now())
			if n++; n%10 == 0 {
				h.reseal(sealsItself())
			}
		}
	}()
	was := ""
	for i := 1; ; i++ {
		time.Sleep(2 * time.Second)
		h.localBlocks(&was)
		h.Tick(time.Now())
		h.Save()
		if i%300 == 0 {
			h.tidy()
		}
	}
}

func (h *Hub) tidy() {
	h.mu.Lock()
	days, mb := h.set.Days, h.set.MaxMB
	h.mu.Unlock()
	used := h.store.Tidy(days, mb)
	h.mu.Lock()
	h.usedMB = used
	h.mu.Unlock()
}

// ---- alerts --------------------------------------------------------------------

func (h *Hub) CloseAlert(id, reason, note, mute string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.alerts {
		if a.ID != id {
			continue
		}
		h.dirty, h.open = true, nil
		a.Note = clean(note, 1000)
		switch reason {
		case "resolved", "expected", "false alarm":
			a.Status, a.Reason, a.Closed = "closed", reason, time.Now()
		case "open":
			a.Status, a.Reason, a.Closed = "open", "", time.Time{}
			return nil
		default:
			return errors.New("choose a reason")
		}
		m := Mute{Rule: a.Rule, Dev: a.Dev}
		switch mute {
		case "same":
			m.Key = a.Key
		case "rule":
		default:
			return nil
		}
		if !h.muted(m.Rule, m.Dev, m.Key) {
			h.set.Mutes = append(h.set.Mutes, m)
		}
		return nil
	}
	return errors.New("no such alert")
}

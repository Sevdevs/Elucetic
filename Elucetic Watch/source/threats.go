package main

// What others have seen doing harm: addresses, sites and files. The lists are fetched once
// a day and compared here, with the logs, with what this PC is connected to and with the
// new files in watched folders. Nothing about this network leaves it.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"elucetic-watch/threat"
	"elucetic-watch/win"
)

const (
	kConn   = "connection"
	kLookup = "name_lookup"
)

type ThreatSet struct {
	Use   map[string]bool `json:"use,omitempty"` // a list that a person turned on or off
	Own   string          `json:"own,omitempty"`
	Never string          `json:"never,omitempty"`
}

func (t ThreatSet) on(l *threat.List) bool {
	if v, ok := t.Use[l.ID]; ok {
		return v
	}
	return !l.Ask
}

type threats struct {
	set  atomic.Pointer[threat.Set]
	work sync.Mutex // one at a time fetches

	mu    sync.Mutex // for what is below
	known map[string]*threat.Known
	at    map[string]time.Time
	errs  map[string]string
	tried map[string]time.Time
	busy  string
	names string    // why the names that are looked up can't be seen; "": they can
	heard time.Time // when they were last seen
	conns int
}

// known is what a list says about an event.
type known struct {
	how  string // out: this side went there; in: it logged in here; file
	what string // the address, name or file
	on   []string
}

func (h *Hub) threatFile(id string) string { return filepath.Join(h.dir, "threats", id+".txt") }

// useThreats puts together what is used now.
func (h *Hub) useThreats() {
	h.mu.Lock()
	s := h.set.Threats
	h.mu.Unlock()
	t := &h.threats
	t.mu.Lock()
	defer t.mu.Unlock()
	var l []*threat.Known
	for _, x := range threat.Lists {
		if k := t.known[x.ID]; k != nil && s.on(x) {
			l = append(l, k)
		}
	}
	if k, _ := threat.Typed(threat.Own, s.Own); k.Count() > 0 {
		l = append(l, k)
	}
	never, _ := threat.Typed("", s.Never)
	t.set.Store(threat.NewSet(l, never))
}

// loadThreats reads the lists that were fetched before.
func (h *Hub) loadThreats() {
	t := &h.threats
	for _, x := range threat.Lists {
		f, err := os.Open(h.threatFile(x.ID))
		if err != nil {
			continue
		}
		st, _ := f.Stat()
		k, err := threat.Read(x, f)
		_ = f.Close()
		if err != nil {
			continue
		}
		t.mu.Lock()
		t.known[x.ID], t.at[x.ID] = k, st.ModTime()
		t.mu.Unlock()
	}
	h.useThreats()
}

const threatMost = 64 << 20

// fetchThreat gets one list. The old one stays until the new one was read and is right.
func (h *Hub) fetchThreat(x *threat.List) (err error) {
	t := &h.threats
	t.mu.Lock()
	t.busy, t.tried[x.ID] = x.ID, time.Now()
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		if t.busy, t.errs[x.ID] = "", ""; err != nil {
			t.errs[x.ID] = "It could not be fetched: " + err.Error()
		}
		t.mu.Unlock()
	}()
	if err := os.MkdirAll(filepath.Dir(h.threatFile("x")), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(h.threatFile("x")), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	for _, places := range x.URLs {
		var b io.ReadCloser
		var err error
		for _, u := range places { // a site can be gone from one day to the next
			var e error
			if b, e = fetchList(u); e == nil {
				err = nil
				break
			}
			err = errors.Join(err, e)
		}
		if err != nil {
			return errors.New(strings.ReplaceAll(err.Error(), "\n", ". "))
		}
		n, err := io.Copy(f, io.LimitReader(b, threatMost))
		_ = b.Close()
		if err == nil && n == threatMost {
			err = errors.New("it is far too long")
		}
		if err == nil {
			_, err = f.WriteString("\n")
		}
		if err != nil {
			return err
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	k, err := threat.Read(x, f)
	if err != nil {
		return err
	}
	t.mu.Lock()
	old := t.known[x.ID]
	t.mu.Unlock()
	if old != nil && k.Count() < old.Count()/2 {
		return fmt.Errorf("the new list has only %d entries, the old one %d", k.Count(), old.Count())
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), h.threatFile(x.ID)); err != nil {
		return err
	}
	t.mu.Lock()
	t.known[x.ID], t.at[x.ID] = k, time.Now()
	t.mu.Unlock()
	h.useThreats()
	return nil
}

// fetchThreats gets the lists that are used and are a day old, or all that are used.
func (h *Hub) fetchThreats(all bool) {
	t := &h.threats
	if !t.work.TryLock() {
		return
	}
	defer t.work.Unlock()
	h.mu.Lock()
	s := h.set.Threats
	h.mu.Unlock()
	for _, x := range threat.Lists {
		t.mu.Lock()
		old, tried := time.Since(t.at[x.ID]) > 23*time.Hour, time.Since(t.tried[x.ID])
		t.mu.Unlock()
		// Spamhaus asks for an hour between two times, and once a day is enough.
		if s.on(x) && tried > time.Hour && (old || all) {
			_ = h.fetchThreat(x) // what went wrong is on the page
		}
	}
}

func (h *Hub) threatLoop() {
	h.loadThreats()
	go h.watchConns()
	go h.watchNames()
	time.Sleep(30 * time.Second) // the page comes first
	for {
		h.fetchThreats(false)
		time.Sleep(10 * time.Minute)
	}
}

// once a name and an hour is enough to tell.
type toldList map[string]time.Time

func (t toldList) again(k string, now time.Time) bool {
	if now.Sub(t[k]) < time.Hour {
		return false
	}
	if len(t) > 5000 {
		for x, at := range t {
			if now.Sub(at) >= time.Hour {
				delete(t, x)
			}
		}
	}
	t[k] = now
	return true
}

// watchConns looks every few seconds at what this PC is connected to. Only an address
// that is on a list is written down.
func (h *Hub) watchConns() {
	told := toldList{}
	for ; ; time.Sleep(10 * time.Second) {
		l := connections()
		h.threats.mu.Lock()
		h.threats.conns = len(l)
		h.threats.mu.Unlock()
		if evs := connEvents(h.threats.set.Load(), l, told, time.Now()); len(evs) > 0 {
			h.Ingest(localID, evs)
		}
	}
}

func connEvents(s *threat.Set, l []win.Conn, told toldList, now time.Time) (evs []Event) {
	seen := map[string]bool{}
	for _, c := range l {
		if seen[c.To] && c.Prog == "" || len(s.Addr(c.To)) == 0 {
			continue
		}
		seen[c.To] = true
		if c.Prog == "" && !now.After(told[c.To].Add(time.Hour)) || !told.again(c.To+"|"+c.Prog, now) {
			continue
		}
		told[c.To] = now
		who := c.Prog
		if who == "" {
			who = "A program that has ended"
		}
		e := Event{T: now, Src: "Connections", Kind: kConn, IP: c.To, F: map[string]string{"port": fmt.Sprint(c.Port), "way": "out"}}
		e.Msg = fmt.Sprintf("%s was connected to %s, port %d", who, c.To, c.Port)
		if c.In {
			e.F["way"] = "in"
			e.Msg = fmt.Sprintf("%s was connected to this PC, port %d (%s)", c.To, c.Port, who)
		}
		if c.Prog != "" {
			e.F["program"] = clean(c.Prog, 200)
		}
		e.Msg = clean(e.Msg, maxMsg)
		evs = append(evs, e)
	}
	return
}

func (h *Hub) watchNames() {
	told := toldList{}
	for {
		err := lookups(func(n string) {
			now := time.Now()
			h.threats.mu.Lock()
			h.threats.names, h.threats.heard = "", now
			h.threats.mu.Unlock()
			if len(h.threats.set.Load().Site(n)) > 0 && told.again(n, now) {
				h.Ingest(localID, []Event{{T: now, Src: "Names", Kind: kLookup, Msg: clean("This PC looked up "+n, 400), F: map[string]string{"site": clean(n, 253)}}})
			}
		})
		if err != nil {
			h.threats.mu.Lock()
			h.threats.names = err.Error()
			h.threats.mu.Unlock()
			time.Sleep(time.Hour)
		}
		time.Sleep(5 * time.Second)
	}
}

// nameServers write which name somebody asked for; the last two are programs that fetch pages for others.
var nameServers = regexp.MustCompile(`(?i)^(dnsmasq|dnsmasq-dhcp|pihole|pihole-ftl|unbound|named|bind|coredns|adguardhome|adguard|dnscrypt-proxy|systemd-resolved|squid|e2guardian)\b`)

// threatLook compares one event with the lists. It needs no lock. An address that only
// knocks, and gets no further, is written with the event but is no alert: on the internet
// that is the weather.
func threatLook(s *threat.Set, e *Event) *known {
	if s.Empty() {
		return nil
	}
	hit := func(how, what string, on []string) *known {
		if len(on) == 0 {
			return nil
		}
		return &known{how: how, what: what, on: on}
	}
	if e.raw != nil {
		for _, f := range []string{"Hashes", "Hash", "SHA256", "sha256"} {
			for _, p := range strings.FieldsFunc(e.raw[f], func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
				if _, v, ok := strings.Cut(p, "="); ok {
					p = v
				}
				if k := hit("file", p, s.File(p)); k != nil {
					if n := cmpOr(e.raw["TargetFilename"], e.raw["ImageLoaded"], e.raw["Image"]); n != "" {
						k.what = n
					}
					return k
				}
			}
		}
		for _, f := range []string{"QueryName", "DestinationHostname"} {
			if k := hit("out", e.raw[f], s.Site(e.raw[f])); k != nil {
				return k
			}
		}
		if d := e.raw["DestinationIp"]; d != "" && !strings.EqualFold(e.raw["Initiated"], "false") {
			if k := hit("out", d, s.Addr(d)); k != nil {
				return k
			}
		}
		if d := e.raw["DestAddress"]; d != "" && e.raw["Direction"] == "%%14593" { // outbound
			if k := hit("out", d, s.Addr(d)); k != nil {
				return k
			}
		}
	}
	if v := e.F["sum"]; v != "" {
		if k := hit("file", e.F["path"], s.File(v)); k != nil {
			return k
		}
	}
	if v := e.F["site"]; v != "" && e.Kind == kLookup {
		return hit("out", v, s.Site(v))
	}
	if e.Kind == kOther && nameServers.MatchString(e.Src) {
		for _, w := range strings.FieldsFunc(e.Msg, func(r rune) bool {
			return r == ' ' || r == '(' || r == ')' || r == '\'' || r == '"' || r == ',' || r == '/' || r == ':' || r == '|'
		}) {
			if strings.Contains(w, ".") {
				if k := hit("out", w, s.Site(w)); k != nil {
					return k
				}
			}
		}
		return nil
	}
	if d := e.F["dst"]; d != "" && e.Kind == kAllow {
		if k := hit("out", d, s.Addr(d)); k != nil {
			return k
		}
	}
	on := s.Addr(e.IP)
	switch {
	case len(on) == 0:
		return nil
	case e.Kind == kConn && e.F["way"] == "out":
		return hit("out", e.IP, on)
	case e.Kind == kLoginOK:
		return hit("in", e.IP, on)
	case slices.Contains(on, threat.Own), e.Kind == kConn && slices.Contains(on, "networks"):
		return hit("came", e.IP, on)
	}
	return hit("", e.IP, on)
}

func cmpOr(l ...string) string {
	for _, s := range l {
		if s != "" && s != "-" {
			return s
		}
	}
	return ""
}

func listNames(on []string) string {
	var l []string
	for _, id := range on {
		if id == threat.Own {
			l = append(l, "your own list")
		} else if x := threat.ByID(id); x != nil {
			l = append(l, x.Name)
		}
	}
	return strings.Join(l, ", ")
}

var threatRules = []*Rule{
	{ID: "threat-in", Name: "Login from a known attacker", Sev: sevCritical, Attack: "T1078",
		What: "Somebody logged in from an address that is on a list of attackers.",
		Do:   "Ask the account's owner whether it was them, over the phone. If not: change the password, end the account's sessions and look at everything it did since. A VPN or a hired server can be on such a list too.",
		check: func(_ *Detector, e *Event) *Hit {
			if e.known == nil || e.known.how != "in" {
				return nil
			}
			return &Hit{Key: e.IP + " " + strings.ToLower(e.User), Title: fmt.Sprintf("%s logged in from %s, a known attacker", cmpOr(e.User, "Somebody"), e.IP)}
		}},
	{ID: "threat-out", Name: "Contact with a known bad address or site", Sev: sevHigh, Attack: "T1071",
		What: "A device here went to an address or site that is on a list of known bad ones.",
		Do:   "Look at which program did it. A browser may have followed a bad link or an advertisement: ask what the person was doing. Any other program needs a closer look, and so does contact that comes back at regular times. If you know that it is fine, put it under Never report, on the page Threat lists.",
		check: func(_ *Detector, e *Event) *Hit {
			if e.known == nil || e.known.how != "out" && e.known.how != "came" {
				return nil
			}
			h := &Hit{Key: strings.ToLower(e.known.what), Title: "Contact with " + e.known.what + ": " + listNames(e.known.on)}
			if e.known.how == "came" {
				h.Title = e.known.what + " came here: " + listNames(e.known.on)
			}
			// Many who are on these two only had a bad neighbour, or sent spam.
			if !slices.Contains(e.known.on, "networks") && !slices.Contains(e.known.on, threat.Own) {
				h.Sev = sevMedium
			}
			return h
		}},
	{ID: "threat-file", Name: "Known malware file", Sev: sevCritical, Attack: "T1204.002",
		What: "A file here is, bit for bit, one that is known as malware.",
		Do:   "Don't open it. Take the computer off the network if the file was started. Find out how it came there, and look for the same file on other computers.",
		check: func(_ *Detector, e *Event) *Hit {
			if e.known == nil || e.known.how != "file" {
				return nil
			}
			return &Hit{Key: strings.ToLower(e.known.what), Title: "Known malware: " + e.known.what}
		}},
}

func init() { rules = append(rules, threatRules...) }

// Threats is for the page.
func (h *Hub) Threats() map[string]any {
	h.mu.Lock()
	s := h.set.Threats
	h.mu.Unlock()
	t := &h.threats
	t.mu.Lock()
	defer t.mu.Unlock()
	type row struct {
		*threat.List
		On    bool      `json:"on"`
		Count int       `json:"count"`
		At    time.Time `json:"at"`
		Error string    `json:"error"`
		Busy  bool      `json:"busy"`
	}
	var l []row
	for _, x := range threat.Lists {
		r := row{List: x, On: s.on(x), At: t.at[x.ID], Error: t.errs[x.ID], Busy: t.busy == x.ID}
		if k := t.known[x.ID]; k != nil {
			r.Count = k.Count()
		}
		l = append(l, r)
	}
	return map[string]any{"lists": l, "own": s.Own, "never": s.Never, "conns": t.conns, "names": t.names, "heard": t.heard}
}

// SetThreats changes one thing: a list on or off, or one of the two texts.
func (h *Hub) SetThreats(q map[string]string) error {
	if x := threat.ByID(q["list"]); x != nil {
		h.mu.Lock()
		use := map[string]bool{}
		for k, v := range h.set.Threats.Use {
			use[k] = v
		}
		use[x.ID] = q["on"] == "yes"
		h.set.Threats.Use, h.dirty = use, true
		h.mu.Unlock()
		h.useThreats()
		if q["on"] == "yes" {
			go h.fetchThreats(false)
		}
		return nil
	}
	own, a := q["own"]
	never, b := q["never"]
	if !a || !b {
		return errors.New("there is no such list")
	}
	for _, s := range []string{own, never} {
		if len(s) > 512<<10 {
			return errors.New("that is too long: 512 kB at most")
		}
		if _, wrong := threat.Typed("", s); len(wrong) > 0 {
			return fmt.Errorf("%q is no address, network, site or file fingerprint", clean(wrong[0], 60))
		}
	}
	h.mu.Lock()
	h.set.Threats.Own, h.set.Threats.Never, h.dirty = own, never, true
	h.mu.Unlock()
	h.useThreats()
	return nil
}

// AskThreats says on which lists something is.
func (h *Hub) AskThreats(q string) (map[string]any, error) {
	s := h.threats.set.Load()
	q = strings.TrimSpace(q)
	k, _ := threat.Typed("", q)
	if k.Count() != 1 {
		return nil, errors.New("type one address, site or file fingerprint")
	}
	if i := strings.Index(q, "://"); i > 0 {
		q, _, _ = strings.Cut(q[i+3:], "/")
		q, _, _ = strings.Cut(q, ":")
	}
	on := s.Addr(q)
	if on == nil {
		on = s.File(q)
	}
	if on == nil {
		on = s.Site(q)
	}
	return map[string]any{"q": clean(q, 253), "on": listNames(on)}, nil
}

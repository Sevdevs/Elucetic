package main

// The Sigma rules: the ones that come with Watch, and the ones people add. Package
// sigma reads and matches them; here they get a switch, and what they find an alert.

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"elucetic-watch/sigma"
)

//go:embed sigma/rules.gz
var sigmaPack []byte

const sigmaID = "sigma-" // before the rule's own number

// noisy: these also fire on two million events of ordinary Windows PCs, for things
// Windows and common programs do themselves. They can be switched on.
var noisy = map[string]bool{
	"6d844f0f-1c18-41af-8f19-33e7654edfc3": true, // any message of a Cisco device with "aaa" in it
	"3a9b8c1e-5b2e-4f7a-9d1c-2a7f3b6e1c55": true, // clearing the Run box, which Windows does too
	"5b2bbc47-dead-4ef7-8908-0cf73fcbecbf": true, // any printer driver that is replaced
	"37774c23-25a1-4adb-bb6d-8bb9fd59c0f8": true, // setup programs that make a restore point
	"d29ada0f-af45-4f27-8f32-f7b77c3dbc4e": true, // Sysmon itself
	"6ea3bf32-9680-422d-9f50-e90716b12a66": true, // the Microsoft Store updating itself
}

type SigmaSet struct {
	Off    bool            `json:"off,omitempty"`    // none of them
	Medium bool            `json:"medium,omitempty"` // the medium ones too
	On     map[string]bool `json:"on,omitempty"`     // switched on one by one
	Own    []SigmaOwn      `json:"own,omitempty"`
}

type SigmaOwn struct {
	Text string `json:"text"`
	By   string `json:"by,omitempty"`
}

type sigmaPart struct {
	once    sync.Once
	release string
	rules   map[string]*sigma.Rule // by number, all of them
	raw     map[string]any         // the "detection" part, to show
	own     map[string]bool
	set     *sigma.Set // the ones in use; nil after a change
}

func (h *Hub) loadSigma() {
	p := &h.sigma
	p.once.Do(func() {
		p.rules, p.raw, p.own = map[string]*sigma.Rule{}, map[string]any{}, map[string]bool{}
		var pack struct {
			Release string           `json:"release"`
			Rules   []map[string]any `json:"rules"`
		}
		z, err := gzip.NewReader(bytes.NewReader(sigmaPack))
		if err == nil {
			err = json.NewDecoder(z).Decode(&pack)
		}
		if err != nil { // a test makes sure this doesn't happen
			return
		}
		p.release = pack.Release
		for _, m := range pack.Rules {
			if r, err := sigma.Compile(m); err == nil {
				p.rules[r.ID], p.raw[r.ID] = r, m["detection"]
			}
		}
		for _, o := range h.set.Sigma.Own {
			ms, _ := sigma.Read(o.Text)
			for _, m := range ms {
				if r, err := sigma.Compile(m); err == nil {
					p.rules[r.ID], p.raw[r.ID], p.own[r.ID] = r, m["detection"], true
				}
			}
		}
	})
}

// sigmaOn says whether a rule is in use. The hub is locked.
func (h *Hub) sigmaOn(r *sigma.Rule) bool {
	s := &h.set.Sigma
	return !s.Off && !h.set.RulesOff[sigmaID+r.ID] && (s.On[r.ID] || h.sigma.own[r.ID] || (!noisy[r.ID] && (r.Level >= sigma.High || s.Medium)))
}

func (h *Hub) sigmaSet() *sigma.Set {
	h.loadSigma()
	if h.sigma.set == nil {
		var l []*sigma.Rule
		for _, r := range h.sigma.rules {
			if h.sigmaOn(r) {
				l = append(l, r)
			}
		}
		sort.Slice(l, func(i, j int) bool { return l[i].ID < l[j].ID })
		h.sigma.set = sigma.NewSet(l)
	}
	return h.sigma.set
}

var reCiscoMsg = regexp.MustCompile(`%[A-Z][A-Z0-9_]*-(?:[A-Z0-9_]+-)?[0-7]-[A-Z0-9_]+`)

// sigmaLook gives the rules an event matches, the most serious first, and the logs it
// belongs to. It is most of the work Watch does, so it runs without holding up the hub:
// a set of rules never changes, it is only replaced.
func sigmaLook(set *sigma.Set, kind string, e *Event) (out []*sigma.Rule, logs []string) {
	var evs []*sigma.Event
	switch {
	case e.raw != nil && e.channel == "linux-program":
		evs = sigma.Program(e.raw)
	case e.raw != nil && e.Kind == kWeb:
		evs = sigma.Visit(e.raw)
	case e.raw != nil && cloudNames[e.channel] != "":
		evs = []*sigma.Event{sigma.InCloud(e.channel, e.raw, e.Msg)}
	case e.raw != nil:
		evs = sigma.Windows(e.channel, e.raw)
	case e.F["event"] != "" || e.Src == "Watch" || e.Kind == kStart || e.Kind == kFile || kind == "demo" || kind == "local":
		return // what Watch noticed itself
	case kind == "agent":
		evs = []*sigma.Event{{Log: sigma.Linux, Text: e.Src + ": " + e.Msg}}
	case reCiscoMsg.MatchString(e.Msg):
		evs = []*sigma.Event{{Log: sigma.Cisco, Text: e.Msg}}
	default:
		evs = []*sigma.Event{{Log: sigma.Linux, Text: e.Src + ": " + e.Msg}}
	}
	for _, x := range evs {
		logs = append(logs, x.Log)
		if x.Log == sigma.Programs && x.Fields["CommandLine"] != "" {
			logs = append(logs, "commands")
		}
		for _, r := range set.Find(x) {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Level > out[j].Level })
	return
}

// about is what an alert is about, so that the same thing again joins it: usually
// the program, the setting or the service. Numbers that change every time are left out.
func about(e *Event) (key, name string) {
	switch {
	case e.Kind == kWeb: // who it was, not each page they tried
		return clean(e.IP, 60), clean("from "+e.IP, 80)
	case cloudNames[e.channel] != "":
		return clean(strings.ToLower(e.User), 200), clean(e.User, 80)
	}
	f := e.raw
	for _, k := range []string{"TargetObject", "ServiceName", "Service", "TaskName", "ThreatName", "Image", "NewProcessName", "ImageLoaded", "SourceImage", "TargetFilename", "PipeName", "QueryName", "ApplicationPath", "TargetUserName", "SubjectUserName"} {
		v := f[k]
		if v == "" || v == "-" {
			continue
		}
		name = v
		if k != "TargetUserName" && k != "SubjectUserName" && k != "TaskName" {
			name = lastPart(`"` + v + `"`)
		}
		return clean(strings.ToLower(reChange.ReplaceAllString(v, "#")), 200), clean(name, 80)
	}
	if e.raw == nil {
		return clean(e.Src, 60), clean(e.Src, 60)
	}
	return "", ""
}

var reChange = regexp.MustCompile(`(?i)S-1-5-21(?:-\d+)+|\{[0-9a-f-]{36}\}|[0-9a-f]{8,}|\d{4,}`)

const mostSigma = 10 // open alerts of one rule on one device; the rest goes together

// raiseSigma makes one alert of what the rules found in one event: the most serious one
// that isn't muted, with the names of the others in the log line. The hub is locked.
func (h *Hub) raiseSigma(rs []*sigma.Rule, e *Event) {
	key, name := about(e)
	for _, r := range rs {
		id, k := sigmaID+r.ID, key
		if h.muted(id, e.Dev, k) {
			continue
		}
		title := r.Title
		if name != "" {
			title += ": " + name
		}
		same, n := false, 0
		for _, a := range h.alerts {
			if a.Status == "open" && a.Rule == id && a.Dev == e.Dev {
				same = same || a.Key == k
				n++
			}
		}
		if !same && n >= mostSigma {
			k, title = "many", r.Title+": many different ones"
			if h.muted(id, e.Dev, k) {
				continue
			}
		}
		hit := &Hit{Key: k, Title: title}
		if e.Kind == kWeb && strings.HasPrefix(e.F["status"], "4") { // tried, and the server refused
			hit.Sev, hit.Title = min(r.Level, sevMedium), title+" (it was refused)"
		}
		h.raise(h.rule(id), hit, e)
		return
	}
}

// mark writes the names of the rules in the log line, with who wrote them, and the
// parts of the event that explain it.
func (e *Event) mark(rs []*sigma.Rule) {
	var names, by []string
	for _, r := range rs {
		names = append(names, r.Title)
		if r.Author != "" && !slices.Contains(by, r.Author) {
			by = append(by, r.Author)
		}
	}
	e.F["sigma"], e.F["sigma_by"] = clean(strings.Join(names, "; "), 600), clean(strings.Join(by, "; "), 600)
	for _, k := range []string{"Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "TargetObject", "Details", "TargetFilename", "ImageLoaded", "SourceImage", "TargetImage", "GrantedAccess", "PipeName", "QueryName", "DestinationIp", "DestinationPort", "ServiceName", "ServiceFileName", "ObjectName", "Hashes"} {
		if v := e.raw[k]; v != "" && v != "-" && v != e.Msg && v != e.F["path"] {
			e.F[k] = clean(v, 1000)
		}
	}
}

// sigmaRule describes a Sigma rule the way Watch's own ones are described.
func (h *Hub) sigmaRule(id string) *Rule {
	h.loadSigma()
	s := h.sigma.rules[strings.TrimPrefix(id, sigmaID)]
	if s == nil || !strings.HasPrefix(id, sigmaID) {
		return nil
	}
	r := &Rule{ID: id, Name: s.Title, What: clean(s.What, 1500), Attack: s.Attack, Sev: s.Level, By: s.Author, Own: h.sigma.own[s.ID]}
	r.Do = "Look at the program and the account behind it, and what else happened around that time."
	var fine []string
	for _, f := range s.False {
		if f = clean(f, 300); f != "" && !strings.EqualFold(f, "unknown") && !strings.EqualFold(f, "unlikely") && !strings.EqualFold(f, "none") {
			fine = append(fine, strings.TrimRight(f, "."))
		}
	}
	if len(fine) > 0 {
		r.Do += " It can be harmless: " + strings.Join(fine, "; ") + "."
	}
	for _, l := range s.Refs {
		if strings.HasPrefix(l, "https://") && len(r.Links) < 8 {
			r.Links = append(r.Links, clean(l, 400))
		}
	}
	return r
}

// recordScript tells Windows to write down every program that starts, with its command,
// and every PowerShell command. Off: not any more.
func recordScript(on bool) string {
	what, line, script := "enable", "1", "1"
	if !on {
		what, line, script = "disable", "0", "0"
	}
	const audit = `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
	const ps = `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	do := "$ErrorActionPreference = 'Stop'; try { " +
		"auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:" + what + " | Out-Null; if ($LASTEXITCODE) { exit 3 }; " +
		"foreach ($k in '" + audit + "','" + ps + "') { if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null } }; " +
		"Set-ItemProperty '" + audit + "' ProcessCreationIncludeCmdLine_Enabled " + line + " -Type DWord; " +
		"Set-ItemProperty '" + ps + "' EnableScriptBlockLogging " + script + " -Type DWord; "
	if on { // 20 MB is full within hours
		do += "if ((Get-WinEvent -ListLog Security).MaximumSizeInBytes -lt 134217728) { wevtutil sl Security /ms:134217728; if ($LASTEXITCODE) { exit 3 } }; "
	}
	return do + "exit 0 } catch { exit 3 }"
}

// ---- for the page -------------------------------------------------------------------

type sigmaRow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Attack string `json:"attack"`
	Sev    int    `json:"sev"`
	Log    string `json:"log"`
	On     bool   `json:"on"`
	Own    bool   `json:"own,omitempty"`
	Noisy  bool   `json:"noisy,omitempty"`
}

// sigmaLogs: the groups people see, and which logs they are about.
var sigmaLogs = []struct{ ID, Name, Need string }{
	{"programs", "Programs that start", "programs"},
	{"sysmon", "Sysmon: files, settings, connections and more", "sysmon"},
	{"powershell", "PowerShell", ""},
	{"security", "Security log", ""},
	{"windows", "Other Windows logs", ""},
	{"linux-programs", "Programs that start on Linux", ""},
	{"linux", "Linux system messages", ""},
	{"web", "Web servers", ""},
	{"cloud", "Cloud: AWS, Azure, Microsoft 365, Google, Okta, GitHub", ""},
	{"cisco", "Cisco", ""},
}

func sigmaGroup(log string) string {
	switch {
	case strings.HasPrefix(log, sigma.Cloud):
		return "cloud"
	case log == sigma.LinuxAudit:
		return sigma.LinuxPrograms
	case !strings.HasPrefix(log, "win:"):
		return log
	case strings.Contains(log, "PowerShell"):
		return "powershell"
	case log == "win:Security":
		return "security"
	}
	return "windows"
}

func (h *Hub) sigmaList() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loadSigma()
	rows, all, on := []sigmaRow{}, map[string]int{}, map[string]int{}
	for _, r := range h.sigma.rules {
		x := sigmaRow{sigmaID + r.ID, r.Title, r.Attack, r.Level, sigmaGroup(r.Log), h.sigmaOn(r), h.sigma.own[r.ID], noisy[r.ID]}
		all[x.Log]++
		if x.On {
			on[x.Log]++
		}
		rows = append(rows, x)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Own != rows[j].Own {
			return rows[i].Own
		}
		if rows[i].Sev != rows[j].Sev {
			return rows[i].Sev > rows[j].Sev
		}
		return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
	})
	type dev struct {
		Name string `json:"name"`
		Seen bool   `json:"seen"`
	}
	type group struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		All     int    `json:"all"`
		On      int    `json:"on"`
		Devices []dev  `json:"devices"`
	}
	groups := []group{}
	for _, g := range sigmaLogs {
		x := group{g.ID, g.Name, all[g.ID], on[g.ID], []dev{}}
		for _, d := range h.devs {
			windows := d.Kind == "local" || d.Health != nil && strings.HasPrefix(d.Health.OS, "Windows")
			seen := time.Time{}
			for l, t := range d.Logs {
				if sigmaGroup(l) == g.ID && t.After(seen) {
					seen = t
				}
			}
			switch g.ID {
			case "linux", "linux-programs":
				if windows || d.Kind == "demo" {
					continue
				}
			case "cisco", "web", "cloud":
				if seen.IsZero() {
					continue
				}
			default:
				if !windows {
					continue
				}
			}
			x.Devices = append(x.Devices, dev{d.Name, time.Since(seen) < 7*24*time.Hour})
		}
		sort.Slice(x.Devices, func(i, j int) bool { return x.Devices[i].Name < x.Devices[j].Name })
		groups = append(groups, x)
	}
	commands := h.devs[localID] != nil && time.Since(h.devs[localID].Logs["commands"]) < 7*24*time.Hour
	return map[string]any{"release": h.sigma.release, "rules": rows, "groups": groups, "off": h.set.Sigma.Off, "medium": h.set.Sigma.Medium, "commands": commands}
}

func (h *Hub) sigmaOne(id string) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.sigmaRule(id)
	if r == nil {
		return nil, errors.New("no such rule")
	}
	s := h.sigma.rules[strings.TrimPrefix(id, sigmaID)]
	return map[string]any{"rule": r, "status": s.Status, "log": s.Src, "detection": h.sigma.raw[s.ID], "on": h.sigmaOn(s)}, nil
}

func (h *Hub) changedSigma() { h.sigma.set, h.dirty = nil, true }

// SwitchSigma turns one rule on or off, "medium" for all of the medium ones, "all" for everything.
func (h *Hub) SwitchSigma(id string, on bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loadSigma()
	s := &h.set.Sigma
	switch id {
	case "all":
		s.Off = !on
	case "medium":
		s.Medium = on
	default:
		n := strings.TrimPrefix(id, sigmaID)
		r := h.sigma.rules[n]
		if r == nil {
			return errors.New("no such rule")
		}
		delete(h.set.RulesOff, sigmaID+n)
		delete(s.On, n)
		if s.Off && on {
			return errors.New("first switch the Sigma rules on")
		}
		if on && !h.sigmaOn(r) {
			if s.On == nil {
				s.On = map[string]bool{}
			}
			s.On[n] = true
		} else if !on && h.sigmaOn(r) {
			h.set.RulesOff[sigmaID+n] = true
		}
	}
	h.changedSigma()
	return nil
}

// AddSigma takes a text with one or more rules, all of them or none.
func (h *Hub) AddSigma(text, by string) (added []string, err error) {
	if len(text) > 60000 {
		return nil, errors.New("this is too long: add the rules in parts")
	}
	ms, err := sigma.Read(text)
	if err != nil {
		return nil, fmt.Errorf("this can't be read as a Sigma rule: %w", err)
	}
	if len(ms) == 0 {
		return nil, errors.New("paste a Sigma rule first")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loadSigma()
	if len(h.set.Sigma.Own) >= 500 {
		return nil, errors.New("there are 500 already: remove some first")
	}
	var rs []*sigma.Rule
	for _, m := range ms {
		r, err := sigma.Compile(m)
		var s sigma.Skip
		if errors.As(err, &s) {
			return nil, fmt.Errorf("Watch can't use this rule: %w", err)
		} else if err != nil {
			return nil, err
		}
		if h.sigma.own[r.ID] || slices.ContainsFunc(rs, func(x *sigma.Rule) bool { return x.ID == r.ID }) {
			return nil, fmt.Errorf("you already have a rule with the number %s: remove it first", r.ID)
		}
		if h.sigma.rules[r.ID] != nil {
			return nil, fmt.Errorf("%q comes with Watch already", r.Title)
		}
		rs = append(rs, r)
	}
	for i, r := range rs {
		h.sigma.rules[r.ID], h.sigma.raw[r.ID], h.sigma.own[r.ID] = r, ms[i]["detection"], true
		added = append(added, r.Title)
	}
	h.set.Sigma.Own = append(h.set.Sigma.Own, SigmaOwn{text, by})
	h.changedSigma()
	return
}

// DropSigma removes a rule somebody added, with the others from the same text.
func (h *Hub) DropSigma(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loadSigma()
	id = strings.TrimPrefix(id, sigmaID)
	for i, o := range h.set.Sigma.Own {
		ms, _ := sigma.Read(o.Text)
		var ids []string
		for _, m := range ms {
			if s, ok := m["id"].(string); ok {
				ids = append(ids, strings.ToLower(strings.TrimSpace(s)))
			}
		}
		if !slices.Contains(ids, id) {
			continue
		}
		for _, x := range ids {
			delete(h.sigma.rules, x)
			delete(h.sigma.raw, x)
			delete(h.sigma.own, x)
			delete(h.set.RulesOff, sigmaID+x)
			delete(h.set.Sigma.On, x)
		}
		h.set.Sigma.Own = slices.Delete(h.set.Sigma.Own, i, i+1)
		h.changedSigma()
		return nil
	}
	return errors.New("only rules that people added can be removed; switch this one off instead")
}

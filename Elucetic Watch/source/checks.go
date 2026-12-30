package main

// What a device looks like from the inside: its settings, the ports it has open
// and the software on it. Devices only send what they read; whether that is safe
// is decided here, so a better check needs no new agent.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Software struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Maker   string `json:"maker,omitempty"`
	// On Debian and Ubuntu: the package it was built from, "openssl 3.0.13-1", when that is another one.
	Source string `json:"source,omitempty"`
}

// Port is a TCP port something listens on.
type Port struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
	Prog string `json:"prog,omitempty"`
}

// Facts is what a device sends. In Values, an empty text means "looked, not set";
// a setting that is missing could not be read, and is never called safe.
type Facts struct {
	OS       string            `json:"os"` // windows or linux
	Software []Software        `json:"software"`
	Ports    []Port            `json:"ports"`
	Values   map[string]string `json:"values"`
}

type record struct {
	At    time.Time `json:"at"`
	Facts Facts     `json:"facts"`
	// The ports seen before, so a program that opens the same one every day is news once.
	Known map[string]time.Time `json:"known"`
}

const (
	good    = "good"
	bad     = "bad"
	unknown = "unknown" // could not be read
	none    = "none"    // doesn't apply here
)

type Check struct {
	ID, OS, Name string
	Sev          int
	Why, Fix     string
	Topic        string // for the reports, see report.go
	Strict       bool   // more than a home needs; no alert when it changes
	test         func(f *Facts) string
}

type Result struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Sev    int    `json:"sev"`
	Why    string `json:"why"`
	Fix    string `json:"fix"`
	Result string `json:"result"`
	Topic  string `json:"topic"`
	Strict bool   `json:"strict,omitempty"`
	Seen   string `json:"seen,omitempty"`   // the value that was found
	Accept string `json:"accept,omitempty"` // why somebody said it is fine here
}

// Accepted is a risk a person chose to live with on one device.
type Accepted struct {
	Dev   string    `json:"dev"`
	Check string    `json:"check"`
	Why   string    `json:"why"`
	Who   string    `json:"who"`
	At    time.Time `json:"at"`
}

// is: bad when the setting has one of these values. fallback is what holds when it isn't set.
func is(key, fallback string, badWhen ...string) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values[key]
		if !ok {
			return unknown
		}
		if v == "" {
			v = fallback
		}
		if v == "?" {
			return unknown
		}
		for _, b := range badWhen {
			if strings.EqualFold(v, b) {
				return bad
			}
		}
		return good
	}
}

// must: good only with exactly this value.
func must(key, fallback, want string) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values[key]
		if v == "" {
			v = fallback
		}
		if !ok || v == "?" {
			return unknown
		}
		if v == want {
			return good
		}
		return bad
	}
}

func onlyIf(key, value string, then func(*Facts) string) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values[key]
		if !ok {
			return unknown
		}
		if v != value {
			return none
		}
		return then(f)
	}
}

// mode: bad when the file's permissions have any of these bits.
func mode(path string, bits uint64) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values["mode:"+path]
		if !ok {
			return unknown
		}
		if v == "" {
			return none
		}
		m, err := strconv.ParseUint(v, 8, 32)
		if err != nil {
			return unknown
		}
		if m&bits != 0 {
			return bad
		}
		return good
	}
}

func firewallOn(profile string) func(*Facts) string {
	return func(f *Facts) string {
		v := f.Values["fw-policy:"+profile] // a policy of the company goes before the PC's own setting
		if v == "" {
			v = f.Values["fw:"+profile]
		}
		switch v {
		case "1":
			return good
		case "0":
			return bad
		}
		return unknown
	}
}

const ssh = "ssh"

// The checks. Each says in plain words why it matters and how to put it right.
var checks = []*Check{
	{ID: "win-firewall-public", OS: "windows", Name: "Firewall is on for public networks", Sev: sevHigh,
		Why: "In a café, hotel or school, everyone on the network can try to reach this PC.", Fix: "Open Windows Security, Firewall and network protection, Public network, and turn it on.", test: firewallOn("Public")},
	{ID: "win-firewall-private", OS: "windows", Name: "Firewall is on for private networks", Sev: sevHigh,
		Why: "One infected device at home or work could reach this PC.", Fix: "Open Windows Security, Firewall and network protection, Private network, and turn it on.", test: firewallOn("Standard")},
	{ID: "win-uac", OS: "windows", Name: "Windows asks before a program gets full rights", Sev: sevHigh,
		Why: "Without the question, any program you start can change the whole PC unnoticed.", Fix: "Search for User Account Control in the Start menu and move the slider up to the second highest place.",
		test: func(f *Facts) string {
			a, b := must("uac", "1", "1")(f), is("uac-ask", "5", "0")(f)
			if a == bad || b == bad {
				return bad
			}
			if a == unknown || b == unknown {
				return unknown
			}
			return good
		}},
	{ID: "win-defender", OS: "windows", Name: "Microsoft Defender checks files as they open", Sev: sevHigh,
		Why: "Malware is stopped most easily before it runs. If you use another antivirus, this is off on purpose: accept it here.", Fix: "Open Windows Security, Virus and threat protection, Manage settings, and turn on Real-time protection.",
		test: func(f *Facts) string {
			a, b := is("defender-off", "0", "1")(f), is("defender-realtime-off", "0", "1")(f)
			if a == bad || b == bad {
				return bad
			}
			if a == unknown || b == unknown {
				return unknown
			}
			return good
		}},
	{ID: "win-defender-drive", OS: "windows", Name: "Defender doesn't skip a whole drive", Sev: sevMedium,
		Why: "Nothing on a skipped drive is checked, so malware can sit there safely.", Fix: "Open Windows Security, Virus and threat protection, Manage settings, Exclusions, and replace the drive with only the folders that need it.",
		test: is("defender-skips-drive", "no", "yes")},
	{ID: "win-rdp", OS: "windows", Name: "Remote Desktop asks for a sign-in first", Sev: sevHigh,
		Why: "Without it, a stranger reaches the sign-in screen, and any weakness in it, without a password.", Fix: "Open Settings, System, Remote Desktop, and require Network Level Authentication. Or turn Remote Desktop off.",
		test: onlyIf("rdp", "on", is("rdp-nla", "?", "0"))},
	{ID: "win-smb1", OS: "windows", Name: "The old SMB 1 file sharing is off", Sev: sevHigh,
		Why: "WannaCry spread through it. Nothing modern needs it.", Fix: "Open Turn Windows features on or off, and untick SMB 1.0/CIFS File Sharing Support.", test: is("smb1", "0", "1")},
	{ID: "win-smb-guest", OS: "windows", Name: "File shares without a password are refused", Sev: sevMedium,
		Why: "A fake server could hand this PC infected files without proving who it is.", Fix: "Give the NAS or share a user name and password, then set the policy Enable insecure guest logons to Disabled.", test: is("smb-guest", "0", "1")},
	{ID: "win-autologon", OS: "windows", Name: "Windows doesn't sign in by itself", Sev: sevHigh,
		Why: "Whoever starts this PC is in, and Windows may keep the password where programs can read it.", Fix: "Press Windows+R, type netplwiz, and tick Users must enter a user name and password.", test: is("autologon", "0", "1")},
	{ID: "win-wdigest", OS: "windows", Name: "Windows doesn't keep readable passwords in memory", Sev: sevHigh,
		Why: "Attackers turn this on to steal passwords from memory.", Fix: "Set UseLogonCredential to 0 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest. If you didn't turn it on, find out who did.", test: is("wdigest", "0", "1")},
	{ID: "win-lsa", OS: "windows", Name: "Sign-in secrets are shielded from other programs", Sev: sevMedium,
		Why: "It makes stealing passwords from memory much harder.", Fix: "Open Windows Security, Device security, Core isolation details, and turn on Local Security Authority protection.", test: is("lsa", "?", "0")},
	{ID: "win-secureboot", OS: "windows", Name: "Secure Boot is on", Sev: sevMedium,
		Why: "It stops malware that loads before Windows does.", Fix: "Turn on Secure Boot in the PC's firmware (BIOS) settings. Have your BitLocker recovery key ready first.", test: is("secureboot", "?", "0")},
	{ID: "win-updates", OS: "windows", Name: "Windows updates itself", Sev: sevHigh,
		Why: "Most attacks use weaknesses that already have an update.", Fix: "Open Settings, Windows Update, and resume updates. If a policy turned them off, set NoAutoUpdate to 0.",
		test: func(f *Facts) string {
			a, b := is("updates-off", "0", "1")(f), is("updates-paused", "no", "yes")(f)
			if a == bad || b == bad {
				return bad
			}
			if a == unknown || b == unknown {
				return unknown
			}
			return good
		}},
	{ID: "win-llmnr", OS: "windows", Name: "The PC doesn't ask strangers for names (LLMNR)", Sev: sevLow,
		Why: "Someone on the same network can answer first and collect your password's hash.", Fix: "Set the policy Turn off multicast name resolution to Enabled (Computer Configuration, Network, DNS Client).", test: must("llmnr", "1", "0")},
	{ID: "win-pslog", OS: "windows", Name: "PowerShell writes down what it runs", Sev: sevLow,
		Why: "Without it, Watch sees far less of what a script did.", Fix: "Set the policy Turn on PowerShell Script Block Logging to Enabled (Windows Components, Windows PowerShell).", test: must("ps-log", "0", "1")},

	{ID: "lin-ssh-root", OS: "linux", Name: "Root can't sign in over SSH with a password", Sev: sevHigh,
		Why: "Every attacker knows the name root, so only the password is left to guess.", Fix: "Set PermitRootLogin no in /etc/ssh/sshd_config, then restart ssh. Check first that another account can use sudo.",
		test: onlyIf(ssh, "yes", is("ssh:permitrootlogin", "prohibit-password", "yes"))},
	{ID: "lin-ssh-password", OS: "linux", Name: "SSH asks for a key, not a password", Sev: sevMedium,
		Why: "Passwords can be guessed day and night. Keys can't.", Fix: "Set up your key and test it, then set PasswordAuthentication no in /etc/ssh/sshd_config and restart ssh.",
		test: onlyIf(ssh, "yes", is("ssh:passwordauthentication", "yes", "yes"))},
	{ID: "lin-ssh-empty", OS: "linux", Name: "SSH refuses empty passwords", Sev: sevHigh,
		Why: "An account without a password would be open to everyone.", Fix: "Set PermitEmptyPasswords no in /etc/ssh/sshd_config and restart ssh.",
		test: onlyIf(ssh, "yes", is("ssh:permitemptypasswords", "no", "yes"))},
	{ID: "lin-uid0", OS: "linux", Name: "Only root has root's rights", Sev: sevHigh,
		Why: "A second account with number 0 is root under another name, a common back door.", Fix: "Look at the account in /etc/passwd. If nobody can explain it, treat this computer as broken into.", test: is("uid0", "", "yes")},
	{ID: "lin-nopass", OS: "linux", Name: "No account in /etc/passwd is without a password", Sev: sevHigh,
		Why: "Such an account lets anyone in.", Fix: "Run sudo passwd -l NAME for that account, or give it a password.", test: is("nopass", "", "yes")},
	{ID: "lin-shadow", OS: "linux", Name: "Password hashes are private", Sev: sevHigh,
		Why: "Whoever can read them can guess the passwords at home, millions a second.", Fix: "Run sudo chmod 640 /etc/shadow.", test: mode("/etc/shadow", 0o027)},
	{ID: "lin-passwd", OS: "linux", Name: "Only root can change the list of accounts", Sev: sevHigh,
		Why: "Any user could make themselves root.", Fix: "Run sudo chmod 644 /etc/passwd.", test: mode("/etc/passwd", 0o022)},
	{ID: "lin-sudoers", OS: "linux", Name: "Only root can change who may use sudo", Sev: sevHigh,
		Why: "Any user could give themselves full rights.", Fix: "Run sudo chmod 440 /etc/sudoers.", test: mode("/etc/sudoers", 0o022)},
	{ID: "lin-crontab", OS: "linux", Name: "Only root can change the system's timed jobs", Sev: sevHigh,
		Why: "Any user could have a command run as root.", Fix: "Run sudo chmod 644 /etc/crontab.", test: mode("/etc/crontab", 0o022)},
	{ID: "lin-aslr", OS: "linux", Name: "Programs load at random places in memory", Sev: sevMedium,
		Why: "It makes many attacks on programs fail.", Fix: "Run sudo sysctl -w kernel.randomize_va_space=2, and remove the line that changed it in /etc/sysctl.d.", test: must("sysctl:kernel/randomize_va_space", "?", "2")},
	{ID: "lin-links", OS: "linux", Name: "Tricks with links in shared folders are blocked", Sev: sevLow,
		Why: "An attacker could get a program to overwrite the wrong file.", Fix: "Run sudo sysctl -w fs.protected_symlinks=1.", test: must("sysctl:fs/protected_symlinks", "?", "1")},
	{ID: "lin-redirects", OS: "linux", Name: "Strangers can't reroute its traffic", Sev: sevLow,
		Why: "Someone on the same network could send the traffic past themselves.", Fix: "Set net.ipv4.conf.all.accept_redirects = 0 in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:net/ipv4/conf/all/accept_redirects", "?", "0")},
	{ID: "lin-firewall", OS: "linux", Name: "A firewall is on", Sev: sevMedium,
		Why: "It keeps ports closed that a program opens by accident. A firewall at your hosting company also counts.", Fix: "On Ubuntu: sudo ufw allow OpenSSH, then sudo ufw enable.", test: is("firewall", "?", "off")},
	{ID: "lin-updates", OS: "linux", Name: "Security updates install by themselves", Sev: sevMedium,
		Why: "Most attacks use weaknesses that already have an update.", Fix: "On Ubuntu and Debian: sudo apt install unattended-upgrades, then sudo dpkg-reconfigure -plow unattended-upgrades.", test: is("updates", "?", "off")},
	{ID: "lin-restart", OS: "linux", Name: "No update is waiting for a restart", Sev: sevLow,
		Why: "Until then, the old, weaker version keeps running.", Fix: "Restart it when that suits you.", test: is("restart", "no", "yes")},

	{ID: "old-services", Name: "No old service that sends passwords readable", Sev: sevHigh,
		Why: "Telnet, FTP and rlogin show passwords to anyone on the way.", Fix: "Turn the service off and use SSH or SFTP.",
		test: func(f *Facts) string {
			for _, p := range f.Ports {
				if p.open() && (p.Port == 21 || p.Port == 23 || p.Port == 512 || p.Port == 513) {
					return bad
				}
			}
			return good
		}},
}

func checkByID(id string) *Check {
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// open: can others on the network reach it, as far as the program is concerned?
func (p Port) open() bool {
	a, err := netip.ParseAddr(p.Addr)
	return err == nil && !a.Unmap().IsLoopback()
}

func (p Port) key() string { return strconv.Itoa(p.Port) + " " + strings.ToLower(p.Prog) }

// Ports whose service gives a lot away when a stranger reaches it.
var riskyPorts = map[int]string{23: "Telnet", 2375: "Docker, without a password", 3389: "Remote Desktop", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 5985: "Windows remote management", 445: "File sharing"}

func (f *Facts) results() (out []Result) {
	for _, c := range checks {
		if c.OS != "" && c.OS != f.OS {
			continue
		}
		if r := c.test(f); r != none {
			out = append(out, Result{ID: c.ID, Name: c.Name, Sev: c.Sev, Why: c.Why, Fix: c.Fix, Result: r, Topic: c.Topic, Strict: c.Strict})
		}
	}
	order := map[string]int{bad: 0, unknown: 1, good: 2}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Result != out[j].Result {
			return order[out[i].Result] < order[out[j].Result]
		}
		return out[i].Sev > out[j].Sev
	})
	return
}

// tidy: a device can send anything, so nothing is taken as it is.
func (f *Facts) tidy() error {
	if f.OS != "windows" && f.OS != "linux" {
		return errors.New("unknown system")
	}
	if len(f.Software) > 20000 || len(f.Ports) > 5000 || len(f.Values) > 500 {
		return errors.New("too much at once")
	}
	for i := range f.Software {
		s := &f.Software[i]
		s.Name, s.Version, s.Maker, s.Source = clean(s.Name, 200), clean(s.Version, 100), clean(s.Maker, 120), clean(s.Source, 300)
	}
	sort.Slice(f.Software, func(i, j int) bool {
		a, b := strings.ToLower(f.Software[i].Name), strings.ToLower(f.Software[j].Name)
		return a < b || a == b && f.Software[i].Version < f.Software[j].Version
	})
	keep, seen := f.Ports[:0], map[Port]bool{}
	for _, p := range f.Ports {
		a, err := netip.ParseAddr(p.Addr)
		if err != nil || p.Port < 1 || p.Port > 65535 {
			continue
		}
		p.Addr, p.Prog = a.WithZone("").Unmap().String(), clean(p.Prog, 100)
		if !seen[p] {
			seen[p] = true
			keep = append(keep, p)
		}
	}
	f.Ports = keep
	sort.Slice(f.Ports, func(i, j int) bool {
		if f.Ports[i].Port != f.Ports[j].Port {
			return f.Ports[i].Port < f.Ports[j].Port
		}
		return f.Ports[i].Addr < f.Ports[j].Addr
	})
	v := make(map[string]string, len(f.Values))
	for k, x := range f.Values {
		v[clean(k, 120)] = clean(x, 1500)
	}
	f.Values = v
	return nil
}

// TakeFacts keeps what a device sent and reports what changed since the last time.
func (h *Hub) TakeFacts(id string, f Facts, now time.Time) error {
	if err := f.tidy(); err != nil {
		return err
	}
	h.mu.Lock()
	if h.devs[id] == nil {
		h.mu.Unlock()
		return errors.New("no such device")
	}
	old := h.facts[id]
	r := &record{At: now, Facts: f, Known: map[string]time.Time{}}
	if old != nil {
		for k, t := range old.Known {
			if now.Sub(t) < 90*24*time.Hour {
				r.Known[k] = t
			}
		}
	}
	var evs []Event
	say := func(kind, msg string, fields map[string]string) {
		evs = append(evs, Event{T: now, Src: "Checks", Kind: kind, Msg: clean(msg, maxMsg), F: fields})
	}
	news := map[string]bool{}
	for _, p := range f.Ports {
		if !p.open() {
			continue
		}
		k := p.key()
		_, was := r.Known[k]
		if nameless := (Port{Port: p.Port}).key(); !was && p.Prog != "" { // the same port, whose program wasn't known then
			if _, was = r.Known[nameless]; was {
				delete(r.Known, nameless)
			}
		}
		r.Known[k] = now
		if old == nil || was || news[k] || p.Port >= 49152 { // from there up, Windows and Linux hand ports out at random
			continue
		}
		news[k] = true
		who := p.Prog
		if who == "" {
			who = "A program"
		}
		say(kPort, fmt.Sprintf("%s now listens on port %d", who, p.Port), map[string]string{"port": strconv.Itoa(p.Port), "path": p.Prog, "address": p.Addr})
	}
	if old != nil && old.Facts.OS == f.OS {
		was := map[string]string{}
		for _, x := range old.Facts.results() {
			was[x.ID] = x.Result
		}
		for _, x := range f.results() {
			if x.Result == bad && was[x.ID] == good && !x.Strict {
				say(kWeaker, "No longer true: "+x.Name, map[string]string{"check": x.ID})
			}
			if x.Result == good && was[x.ID] == bad {
				say(kOther, "Now in order: "+x.Name, map[string]string{"check": x.ID})
			}
		}
		if len(old.Facts.Software) > 0 && len(f.Software) > 0 { // an empty list means it could not be read
			softwareNews(old.Facts.Software, f.Software, say)
		}
	}
	if h.facts == nil {
		h.facts = map[string]*record{}
	}
	h.facts[id] = r // never changed afterwards, only replaced
	h.mu.Unlock()
	if len(evs) > 0 {
		h.Ingest(id, evs)
	}
	if old != nil && (!slices.Equal(old.Facts.Software, f.Software) || old.Facts.Values["build"] != f.Values["build"]) {
		go func() { _ = h.Assess(id) }()
	} else if old == nil && id != localID { // this PC is compared at the start anyway
		go func() { _ = h.Assess(id) }()
	}
	return h.saveFacts(id, r)
}

func softwareNews(old, now []Software, say func(kind, msg string, f map[string]string)) {
	type k struct{ n, v string }
	index := func(l []Software) (all map[k]bool, names map[string]string) {
		all, names = map[k]bool{}, map[string]string{}
		for _, s := range l {
			all[k{s.Name, s.Version}] = true
			names[s.Name] = s.Version
		}
		return
	}
	a, an := index(old)
	b, bn := index(now)
	n := 0
	tell := func(msg, name string) {
		if n++; n <= 200 { // a big upgrade is hundreds of lines; the list itself has them all
			say(kSoftware, msg, map[string]string{"software": name})
		}
	}
	for _, s := range now {
		if a[k{s.Name, s.Version}] {
			continue
		}
		if v, ok := an[s.Name]; ok && !b[k{s.Name, v}] {
			tell(strings.TrimSpace(s.Name+" was changed from "+v+" to "+s.Version), s.Name)
		} else {
			tell(strings.TrimSpace(s.Name+" "+s.Version)+" was installed", s.Name)
		}
	}
	for _, s := range old {
		if _, ok := bn[s.Name]; !ok {
			tell(strings.TrimSpace(s.Name+" "+s.Version)+" was removed", s.Name)
		}
	}
	if n > 200 {
		say(kSoftware, fmt.Sprintf("And %d more changes to software", n-200), nil)
	}
}

// ---- keeping them --------------------------------------------------------------

func (h *Hub) factsFile(id string) string { return filepath.Join(h.dir, "facts", id+".json") }

func (h *Hub) saveFacts(id string, r *record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	h.saving.Lock()
	defer h.saving.Unlock()
	h.mu.Lock()
	gone := h.devs[id] == nil // removed in the meantime
	h.mu.Unlock()
	if gone {
		return nil
	}
	p := h.factsFile(id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// loadFacts reads them back at the start. A damaged file only costs its history.
func (h *Hub) loadFacts() {
	h.facts = map[string]*record{}
	for id := range h.devs {
		b, err := os.ReadFile(h.factsFile(id))
		if err != nil {
			continue
		}
		var r record
		if json.Unmarshal(b, &r) == nil && r.Facts.tidy() == nil {
			h.facts[id] = &r
		}
	}
}

// localFacts looks at this PC itself, at the start and then every hour.
func (h *Hub) localFacts() {
	time.Sleep(10 * time.Second) // the page comes first
	for {
		if f, ok := readFacts(); ok {
			if err := h.TakeFacts(localID, f, time.Now()); err != nil {
				h.mu.Lock()
				h.problem = "The checks of this PC could not be kept: " + err.Error()
				h.mu.Unlock()
			}
		}
		time.Sleep(time.Hour)
	}
}

// ---- for the page --------------------------------------------------------------

type deviceChecks struct {
	Dev      string    `json:"dev"`
	At       time.Time `json:"at"`
	OS       string    `json:"os"`
	Results  []Result  `json:"results"`
	Ports    []portRow `json:"ports"`
	Software int       `json:"software"`
}

type portRow struct {
	Port
	Open bool   `json:"open"`
	Note string `json:"note,omitempty"`
}

func (h *Hub) accepted(dev, check string) *Accepted {
	for i := range h.set.Accepted {
		if a := &h.set.Accepted[i]; a.Dev == dev && a.Check == check {
			return a
		}
	}
	return nil
}

func (h *Hub) Checks() []deviceChecks {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []deviceChecks{}
	for id, r := range h.facts {
		if h.devs[id] == nil {
			continue
		}
		d := deviceChecks{Dev: id, At: r.At, OS: r.Facts.OS, Results: r.Facts.results(), Ports: []portRow{}, Software: len(r.Facts.Software)}
		for i := range d.Results {
			if a := h.accepted(id, d.Results[i].ID); a != nil {
				d.Results[i].Accept = a.Who + ": " + a.Why
			}
		}
		for _, p := range r.Facts.Ports {
			row := portRow{Port: p, Open: p.open()}
			if row.Open {
				row.Note = riskyPorts[p.Port]
			}
			d.Ports = append(d.Ports, row)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Dev == localID) != (out[j].Dev == localID) {
			return out[i].Dev == localID
		}
		return strings.ToLower(h.devs[out[i].Dev].Name) < strings.ToLower(h.devs[out[j].Dev].Name)
	})
	return out
}

func (h *Hub) Software(dev string) ([]Software, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.facts[dev]
	if r == nil {
		return nil, errors.New("nothing is known about that device yet")
	}
	return append([]Software{}, r.Facts.Software...), nil
}

// Accept records that a person chose to live with a risk; without a reason it is taken back.
func (h *Hub) Accept(dev, check, why, who string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.devs[dev] == nil || checkByID(check) == nil && !strings.HasPrefix(check, "weak:") {
		return errors.New("that check is gone")
	}
	keep := []Accepted{}
	for _, a := range h.set.Accepted {
		if a.Dev != dev || a.Check != check {
			keep = append(keep, a)
		}
	}
	if why = clean(why, 300); why != "" {
		keep = append(keep, Accepted{Dev: dev, Check: check, Why: why, Who: clean(who, 60), At: time.Now()})
	}
	h.set.Accepted, h.dirty = keep, true
	return nil
}

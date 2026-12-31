package main

// The detection rules. A rule looks at each event as it arrives and may raise an
// alert. Some need only one event; others count events over a few minutes.
// Attack is the MITRE ATT&CK technique the rule looks for.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	sevLow = iota + 1
	sevMedium
	sevHigh
	sevCritical
)

type Rule struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	What   string   `json:"what"`
	Do     string   `json:"do"` // what to check first
	Attack string   `json:"attack"`
	Sev    int      `json:"sev"`
	By     string   `json:"by,omitempty"`    // who wrote it, for a Sigma rule
	Own    bool     `json:"own,omitempty"`   // added by somebody here
	Links  []string `json:"links,omitempty"` // to read more
	check  func(d *Detector, e *Event) *Hit
}

// Hit is a rule that matched. Key groups repeats of the same thing into one alert.
type Hit struct {
	Key, Title string
	Sev        int // 0: the rule's own
}

type mark struct {
	t time.Time
	v string
	n int
}

// Detector keeps the short memory the counting rules need.
type Detector struct{ seen map[string][]mark }

func NewDetector() *Detector { return &Detector{seen: map[string][]mark{}} }

const keepMarks = 400

// add remembers something and returns what was remembered under the key in the
// window that ends with this event. Times are the events' own, so logs that
// arrive late are still counted correctly.
func (d *Detector) add(key string, t time.Time, v string, n int, window time.Duration) (total int, distinct map[string]bool) {
	m := append(d.seen[key], mark{t, v, n})
	if len(m) > keepMarks {
		m = m[len(m)-keepMarks:]
	}
	d.seen[key] = m
	if len(d.seen) > 2*maxKeys { // in between the regular clean-ups
		d.shrink()
	}
	return d.count(key, t, window)
}

func (d *Detector) count(key string, t time.Time, window time.Duration) (total int, distinct map[string]bool) {
	distinct = map[string]bool{}
	for _, x := range d.seen[key] {
		if !x.t.After(t) && t.Sub(x.t) <= window {
			total += x.n
			distinct[x.v] = true
		}
	}
	return
}

const daily = "day|" // keys that count over a day instead of minutes

// forget drops memory nothing will ask for again.
func (d *Detector) forget(before time.Time) {
	for k, m := range d.seen {
		limit := before
		if strings.HasPrefix(k, daily) {
			limit = before.Add(-24 * time.Hour)
		}
		if m[len(m)-1].t.Before(limit) {
			delete(d.seen, k)
		}
	}
	d.shrink()
}

const maxKeys = 50000

// shrink: a flood of made-up addresses must not fill the memory, but it must not
// wipe out what is known about the real attacker either. What was heard of least
// and longest ago goes first.
func (d *Detector) shrink() {
	if len(d.seen) <= maxKeys {
		return
	}
	type key struct {
		k string
		n int
		t time.Time
	}
	ks := make([]key, 0, len(d.seen))
	for k, m := range d.seen {
		ks = append(ks, key{k, min(len(m), 5), m[len(m)-1].t})
	}
	sort.Slice(ks, func(i, j int) bool {
		if ks[i].n != ks[j].n {
			return ks[i].n < ks[j].n
		}
		return ks[i].t.Before(ks[j].t)
	})
	for _, k := range ks[:len(ks)-maxKeys/2] {
		delete(d.seen, k.k)
	}
}

// times is how often the thing in one event happened: devices may write "repeated 5 times".
func times(e *Event) int {
	n, _ := strconv.Atoi(e.F["n"])
	return min(max(n, 1), 1000)
}

const manyAddresses = 5

func from(e *Event) string {
	if e.IP != "" {
		return e.IP
	}
	return "this device"
}

var (
	reBadScript = regexp.MustCompile(`(?i)([-/]e(c|n[a-z]*)?\s+"?[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|downloadfile|invoke-mimikatz|invoke-expression|\biex\b.*(http|webclient|irm|iwr)|\b(irm|iwr)\b.*\|\s*iex|amsiutils|amsiinitfailed|add-mppreference\s.*-exclusion|set-mppreference\s.*-disable|sekurlsa|minidump.*lsass|lsass.*minidump)`)
	reBadProc   = regexp.MustCompile(`(?i)(vssadmin(\.exe)?"?\s+(delete\s+shadows|resize\s+shadowstorage)|shadowcopy"?\s+delete|win32_shadowcopy.*(delete|remove-)|ntdsutil.*\bifm\b|wbadmin(\.exe)?"?\s+delete|bcdedit.*recoveryenabled\s+no|wevtutil(\.exe)?"?\s+(cl|clear-log)|certutil(\.exe)?"?.*-urlcache|mshta(\.exe)?"?\s+https?:|rundll32.*comsvcs.*minidump|reg(\.exe)?"?\s+save\s+hklm\\(sam|security|system)|procdump.*lsass)`)
	reTempPath  = regexp.MustCompile(`(?i)(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\[^\\]+\.(exe|bat|ps1)|powershell|cmd(\.exe)?\s+/c|%comspec%|\\\\[^\\]+\\admin\$)`)
	reBadSudo   = regexp.MustCompile(`(/etc/shadow|/etc/sudoers|\bnc(at)?\b.*\s-\w*e|/dev/tcp/|\b(curl|wget)\b.*\|\s*(ba)?sh|history\s+-c|chattr\s+-i|systemctl\s+(stop|disable|mask)\s+\S*(rsyslog|auditd|syslog|ufw|firewalld|elucetic)|ufw\s+disable|(rm|truncate|shred)\s.*(/var/log|\.bash_history)|chmod\s+(u\+s|[42]\d{3}))`)
	// Services and drivers Windows and common software add all the time.
	reKnownSvc = regexp.MustCompile(`(?i)^"?(\\systemroot\\|%systemroot%\\|system32\\|c:\\windows\\system32\\(drivers|driverstore)\\|c:\\programdata\\microsoft\\windows defender\\|c:\\program files( \(x86\))?\\microsoft\\edge(update|webview)?\\|c:\\program files\\elucetic agent\\elucetic-agent\.exe" (run|apply-update)$)`)
)

var rules = []*Rule{
	{ID: "break-in", Name: "Login after many failures", Sev: sevCritical, Attack: "T1110",
		What: "Someone failed to log in at least five times, then got in.",
		Do:   "Ask the account's owner if it was them. If not, change the password and look at everything the account did since.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLoginOK {
				return nil
			}
			key := "fail|" + e.Dev + "|" + e.IP
			if e.IP == "" {
				key = "failu|" + e.Dev + "|" + strings.ToLower(e.User)
			}
			n, _ := d.count(key, e.T, 15*time.Minute)
			if n >= 5 {
				return &Hit{Key: from(e) + "|" + e.User, Title: fmt.Sprintf("%s logged in from %s after %d failed tries", e.User, from(e), n)}
			}
			// The guesses may have come from many addresses, each trying only a few.
			// A key can't be guessed, so a login with one is not the guesser.
			if e.F["method"] == "publickey" {
				return nil
			}
			all, addrs := d.count("failu|"+e.Dev+"|"+strings.ToLower(e.User), e.T, 15*time.Minute)
			if delete(addrs, ""); len(addrs) < manyAddresses || all < 10 {
				return nil
			}
			return &Hit{Key: from(e) + "|" + e.User, Sev: sevHigh, Title: fmt.Sprintf("%s logged in from %s while %d addresses were guessing its password", e.User, from(e), len(addrs))}
		}},
	{ID: "brute-force", Name: "Password guessing", Sev: sevMedium, Attack: "T1110.001",
		What: "Eight or more failed logins from one place within five minutes.",
		Do:   "Check whether the address is yours. If not, block it on the firewall and make sure the login isn't open to the internet.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLoginFail {
				return nil
			}
			d.add("failu|"+e.Dev+"|"+strings.ToLower(e.User), e.T, e.IP, times(e), 0)
			n, _ := d.add("fail|"+e.Dev+"|"+e.IP, e.T, strings.ToLower(e.User), times(e), 5*time.Minute)
			if n < 8 || e.Src == "Elucetic" && e.IP != "" { // that one has a stricter rule of its own
				return nil
			}
			return &Hit{Key: from(e), Title: "Password guessing from " + from(e)}
		}},
	{ID: "spray", Name: "Many accounts tried", Sev: sevHigh, Attack: "T1110.003",
		What: "One address tried five or more different account names within ten minutes.",
		Do:   "This is a tool, not a person who forgot a password. Block the address and check that none of the accounts got in.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLoginFail || e.IP == "" {
				return nil
			}
			_, users := d.count("fail|"+e.Dev+"|"+e.IP, e.T, 10*time.Minute) // counted by brute-force above
			users[strings.ToLower(e.User)] = true
			if len(users) < 5 {
				return nil
			}
			return &Hit{Key: e.IP, Title: fmt.Sprintf("%s is trying many different accounts", e.IP)}
		}},
	{ID: "slow-guess", Name: "Slow password guessing", Sev: sevMedium, Attack: "T1110.001",
		What: "Thirty or more failed logins from one place within a day, slowly enough to stay under the other limits.",
		Do:   "Often a device or script with an old password: check what is at that address. If it isn't yours, block it.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLoginFail {
				return nil
			}
			n, _ := d.add(daily+e.Dev+"|"+e.IP, e.T, "", times(e), 24*time.Hour)
			if fast, _ := d.count("fail|"+e.Dev+"|"+e.IP, e.T, 5*time.Minute); n < 30 || fast >= 8 || e.Src == "Elucetic" && e.IP != "" { // fast: brute-force has it
				return nil
			}
			return &Hit{Key: from(e), Title: "Slow password guessing from " + from(e)}
		}},
	{ID: "many-from", Name: "One account tried from many places", Sev: sevHigh, Attack: "T1110.004",
		What: "Five or more addresses tried to log in to the same account within ten minutes. Attackers spread their guesses to stay under limits per address.",
		Do:   "Change that account's password if it is used anywhere else, turn on a second factor, and don't leave the login open to the internet.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLoginFail || e.IP == "" || e.User == "" {
				return nil
			}
			_, addrs := d.count("failu|"+e.Dev+"|"+strings.ToLower(e.User), e.T, 10*time.Minute) // counted by brute-force above
			if delete(addrs, ""); len(addrs) < manyAddresses {
				return nil
			}
			return &Hit{Key: strings.ToLower(e.User), Title: "Many addresses are trying the account " + e.User}
		}},
	{ID: "locked", Name: "Account locked", Sev: sevMedium, Attack: "T1110",
		What: "Windows locked an account after too many wrong passwords.",
		Do:   "Ask the account's owner. An old password saved on a phone or a mapped drive is a common harmless cause.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLocked {
				return nil
			}
			return &Hit{Key: e.User, Title: "The account " + e.User + " was locked"}
		}},
	{ID: "port-scan", Name: "Port scan", Sev: sevMedium, Attack: "T1046",
		What: "The firewall blocked one address on 15 or more different ports within a minute.",
		Do:   "From the internet this is everyday noise. From inside your own network it matters: find out which device it is.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kBlock || e.IP == "" || e.F["port"] == "" {
				return nil
			}
			_, ports := d.add("scan|"+e.Dev+"|"+e.IP, e.T, e.F["dst"]+":"+e.F["port"], 1, time.Minute)
			if len(ports) < 15 {
				return nil
			}
			h := &Hit{Key: e.IP, Title: "Port scan from " + e.IP}
			if privateIP(e.IP) {
				h.Sev, h.Title = sevHigh, "Port scan from inside your network: "+e.IP
			}
			return h
		}},
	{ID: "log-cleared", Name: "Logs cleared", Sev: sevHigh, Attack: "T1070.001",
		What: "A Windows event log was emptied or its file was deleted, which hides what happened before.",
		Do:   "Find out who did it and why. Watch still has the events it collected before that.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kCleared {
				return nil
			}
			return &Hit{Key: e.Src, Title: e.Msg}
		}},
	{ID: "clock", Name: "The clock was changed", Sev: sevMedium, Attack: "T1070.006",
		What: "Somebody or some program set the clock of a Windows PC ten minutes or more ahead or back. Wrong times hide when something really happened, and can keep expired passwords, tickets and certificates alive.",
		Do:   "Normal once when a PC was off for long, or runs two systems. Otherwise find out who did it, and look at what happened around then.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kClock {
				return nil
			}
			return &Hit{Key: e.User, Title: e.Msg}
		}},
	{ID: "logging-off", Name: "Logging stopped or changed", Sev: sevMedium, Attack: "T1562",
		What: "A Linux logging service stopped, or someone changed what Windows records.",
		Do:   "Normal while a Linux machine shuts down or restarts. Otherwise find out who stopped it.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLogStop && e.Kind != kAuditOff {
				return nil
			}
			return &Hit{Key: e.Kind, Title: e.Msg}
		}},
	{ID: "new-admin", Name: "New administrator", Sev: sevHigh, Attack: "T1098",
		What: "An account was given administrator rights (Administrators, sudo, wheel, docker).",
		Do:   "Make sure someone you trust did this on purpose.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kAdminAdd {
				return nil
			}
			t := e.Msg
			if g := e.F["group"]; g != "" {
				t = e.User + " was added to the " + g + " group"
			}
			return &Hit{Key: t, Title: t}
		}},
	{ID: "new-user", Name: "New account", Sev: sevMedium, Attack: "T1136",
		What: "A new user account was created.",
		Do:   "Expected when you add someone or install some server software. Otherwise find out who made it.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kUserAdd {
				return nil
			}
			return &Hit{Key: e.User, Title: "New account: " + e.User}
		}},
	{ID: "new-service", Name: "Unusual new service", Sev: sevMedium, Attack: "T1543.003",
		What: "A new Windows service was installed outside Windows' own folders. High when it runs from a temporary or user folder, or runs a script.",
		Do:   "Look at the path. Installing software you chose does this too.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kService || reKnownSvc.MatchString(e.F["path"]) {
				return nil
			}
			h := &Hit{Key: e.Msg, Title: e.Msg}
			if reTempPath.MatchString(e.F["path"]) {
				h.Sev = sevHigh
			}
			return h
		}},
	{ID: "new-task", Name: "New scheduled job", Sev: sevLow, Attack: "T1053",
		What: "A scheduled task or cron job was added. High when it runs a script or something in a temporary folder.",
		Do:   "Attackers use these to come back after a restart. Check what it runs.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kTask {
				return nil
			}
			t := e.Msg
			if e.Src == "crontab" {
				t = e.User + " changed their cron jobs"
			}
			h := &Hit{Key: t, Title: t}
			if reTempPath.MatchString(e.F["path"]) {
				h.Sev = sevHigh
			}
			return h
		}},
	{ID: "startup-file", Name: "System file changed", Sev: sevMedium, Attack: "T1543",
		What: "A Linux file that decides who can log in or what starts by itself was changed.",
		Do:   "Software updates do this. If nothing was being updated, open the file and check what is new.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kFile || e.Src != "files" {
				return nil
			}
			h := &Hit{Key: e.F["path"], Title: e.Msg}
			if e.F["path"] == "/etc/ld.so.preload" {
				h.Sev = sevCritical // hardly ever used, except by rootkits
			}
			return h
		}},
	{ID: "start", Name: "New program that starts by itself", Sev: sevMedium, Attack: "T1547.001",
		What:  "Something on this Windows PC now starts by itself, or a setting or file changed that decides what starts, who may sign in or where names lead (the hosts file).",
		Do:    "Do you know the program, and did you just install or update it? If not, look at where the file is, and at which programs ran just before.",
		check: checkStart},
	{ID: "folder", Name: "Change in a watched folder", Sev: sevMedium, Attack: "T1565.001",
		What:  "Files were added, changed or deleted in a folder you asked Watch to keep an eye on. Very many at once can be ransomware, which rewrites every file it finds.",
		Do:    "Check whether somebody was working there or a program was updating. With many files at once and nobody working: take the device off the network first.",
		check: checkFolder},
	{ID: "web-scan", Name: "Somebody is trying out a website", Sev: sevMedium, Attack: "T1595",
		What: "One address asked a web server for many pages that don't exist or that it may not see. That is how a program looks for weak spots.",
		Do:   "Websites on the internet get this every day. Look whether any request from this address did work (status 200), and block the address if it goes on.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kWeb || e.IP == "" || len(e.F["status"]) != 3 || e.F["status"][0] != '4' {
				return nil
			}
			if _, pages := d.add("web|"+e.Dev+"|"+e.IP, e.T, e.F["page"], 1, 5*time.Minute); len(pages) < 30 {
				return nil
			}
			return &Hit{Key: e.IP, Title: "Many failed requests to the web server from " + e.IP}
		}},
	{ID: "bad-script", Name: "Suspicious PowerShell", Sev: sevHigh, Attack: "T1059.001",
		What: "PowerShell ran something attackers often use: hidden (encoded) commands, downloading and running code, or switching off protection.",
		Do:   "Read the script in the alert. Some installers and admin scripts do this too.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kScript && !(e.Kind == kProcess && strings.Contains(strings.ToLower(e.F["path"]), "powershell")) {
				return nil
			}
			m := reBadScript.FindString(e.Msg)
			if m == "" {
				return nil
			}
			if len(m) > 40 {
				m = m[:40] + "…"
			}
			return &Hit{Key: strings.ToLower(m), Title: "Suspicious PowerShell: " + clean(m, 60)}
		}},
	{ID: "bad-command", Name: "Attacker's command", Sev: sevHigh, Attack: "T1490",
		What: "A program was started the way ransomware and password thieves do it, such as deleting backups or copying the password database. Needs Windows' process logging to be on.",
		Do:   "Unless you did this yourself, disconnect the device from the network and investigate.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kProcess {
				return nil
			}
			m := reBadProc.FindString(e.Msg)
			if m == "" {
				return nil
			}
			return &Hit{Key: strings.ToLower(clean(m, 60)), Title: "Suspicious command: " + clean(m, 80)}
		}},
	{ID: "malware", Name: "Malware found", Sev: sevHigh, Attack: "T1204",
		What: "Microsoft Defender found malware.",
		Do:   "Check in Windows Security that it was removed, and find out where the file came from.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kMalware {
				return nil
			}
			return &Hit{Key: e.F["threat"], Title: "Malware found: " + e.F["threat"]}
		}},
	{ID: "av-off", Name: "Protection turned off", Sev: sevHigh, Attack: "T1562.001",
		What: "Microsoft Defender's protection was turned off.",
		Do:   "Turn it back on. Installing another antivirus also does this.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kAVOff {
				return nil
			}
			return &Hit{Key: "av", Title: e.Msg}
		}},
	{ID: "sudo-fail", Name: "Failed sudo", Sev: sevMedium, Attack: "T1548.003",
		What: "Someone got their sudo password wrong three times within five minutes, or isn't allowed to use sudo.",
		Do:   "Ask the user. On a server account that should never use sudo, treat it as a break-in.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kSudoFail {
				return nil
			}
			n, _ := strconv.Atoi(e.F["n"])
			if t, _ := d.add("sudo|"+e.Dev+"|"+e.User, e.T, "", min(max(n, 1), 10), 5*time.Minute); t < 3 {
				return nil
			}
			return &Hit{Key: e.User, Title: e.User + " failed to use sudo"}
		}},
	{ID: "sudo-risky", Name: "Risky sudo command", Sev: sevMedium, Attack: "T1548.003",
		What: "An administrator ran something that reads passwords, wipes logs, opens a remote shell or turns off protection.",
		Do:   "Fine if it was you. Otherwise find out who was using the account.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kSudo || !reBadSudo.MatchString(e.F["command"]) {
				return nil
			}
			return &Hit{Key: e.User + "|" + e.F["command"], Title: e.User + " ran: " + clean(e.F["command"], 90)}
		}},
	{ID: "root-login", Name: "Direct root login", Sev: sevMedium, Attack: "T1078",
		What: "Someone logged in over SSH as root.",
		Do:   "Log in with your own account and use sudo instead, then set PermitRootLogin no.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kLoginOK || e.User != "root" || !strings.HasPrefix(e.Src, "sshd") {
				return nil
			}
			return &Hit{Key: e.IP, Title: "root logged in over SSH from " + from(e)}
		}},
	{ID: "new-device", Name: "New device on the network", Sev: sevLow, Attack: "T1200",
		What: "Something joined your network that the map had not seen before.",
		Do:   "Usually a visitor's phone or a new gadget. If you don't recognise it, change the Wi-Fi password. Phones that hide their real address can show up again as new.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kNewDev {
				return nil
			}
			return &Hit{Key: e.F["mac"], Title: e.Msg}
		}},
	{ID: "gateway", Name: "Router impersonated", Sev: sevHigh, Attack: "T1557.002",
		What: "Another device on your network is answering as if it were the router. Attackers do this to read or change traffic (ARP spoofing).",
		Do:   "Don't log in to anything on this network until you know why. Find the device on the map and disconnect it. Some backup routers and mesh Wi-Fi systems do this too.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kGateway {
				return nil
			}
			return &Hit{Key: e.F["mac"], Title: e.Msg}
		}},
	{ID: "new-port", Name: "New open port", Sev: sevLow, Attack: "T1571",
		What: "A program on this device started to listen for connections from the network, on a port Watch had not seen it use before.",
		Do:   "Often a new program or game. If you don't know the program, look at what was installed around then, and close the port in the firewall.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kPort {
				return nil
			}
			h := &Hit{Key: e.F["port"] + " " + strings.ToLower(e.F["path"]), Title: e.Msg}
			n, _ := strconv.Atoi(e.F["port"])
			if what := riskyPorts[n]; what != "" {
				h.Sev, h.Title = sevHigh, e.Msg+" ("+what+")"
			}
			return h
		}},
	{ID: "weakness", Name: "Known weakness", Sev: sevMedium, Attack: "T1190",
		What: "A program on this device has a known weakness that attackers use, or one that is rated critical.",
		Do:   "Open Weaknesses to see which version closes it, and update the program. If you don't need the program, remove it.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kWeak {
				return nil
			}
			h := &Hit{Key: e.F["software"], Title: e.Msg}
			if e.F["how"] == "high" {
				h.Sev = sevHigh
			}
			return h
		}},
	{ID: "weaker", Name: "Safe setting undone", Sev: sevMedium, Attack: "T1562",
		What: "A setting that protected this device was safe at the last check and isn't any more.",
		Do:   "If you or a program you trust changed it, open Device checks to see how to put it back. If nobody did, look at who was logged in at the time.",
		check: func(d *Detector, e *Event) *Hit {
			if e.Kind != kWeaker {
				return nil
			}
			h := &Hit{Key: e.F["check"], Title: e.Msg}
			if c := checkByID(e.F["check"]); c != nil {
				h.Sev = c.Sev
			}
			return h
		}},
	{ID: "flood", Name: "Device sends too much", Sev: sevHigh, Attack: "T1562",
		What: "This device sent so many log lines today that Watch no longer writes all of them down. The rules still check every line. What other devices send is kept as always.",
		Do:   "Find out what it writes so much of. It can be a program that went wrong, or somebody who hopes that what matters gets lost in it."},
	{ID: "silent", Name: "Device stopped reporting", Sev: sevMedium, Attack: "T1562",
		What: "A device with the Elucetic agent hasn't been heard from for five minutes.",
		Do:   "Usually it is switched off or lost its network. If it should be on, check it: attackers stop monitoring first."},
}

func ruleByID(id string) *Rule {
	for _, r := range rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

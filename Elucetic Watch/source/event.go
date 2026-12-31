package main

// What a log line becomes: one common form for Windows events, Linux logs and
// firewall messages, so they can be searched and checked together.

import (
	"encoding/csv"
	"encoding/xml"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"elucetic-watch/win"
)

type Event struct {
	ID   uint64            `json:"id"`
	T    time.Time         `json:"t"`
	Dev  string            `json:"dev"`
	Src  string            `json:"src"`  // the log it came from: Security, sshd, syslog...
	Kind string            `json:"kind"` // what happened, see the constants
	User string            `json:"user,omitempty"`
	IP   string            `json:"ip,omitempty"` // the other side: who logged in, who was blocked
	Msg  string            `json:"msg"`
	F    map[string]string `json:"f,omitempty"`

	raw     map[string]string // a Windows event as it came, for the Sigma rules
	channel string
	known   *known // what the threat lists say about it
	extra   bool   // only worth keeping when a Sigma rule finds something in it
}

const (
	kOther     = "other"
	kLoginOK   = "login_ok"
	kLoginFail = "login_fail"
	kLocked    = "account_locked"
	kUserAdd   = "user_added"
	kUserDel   = "user_removed"
	kAdminAdd  = "admin_added"
	kGroupAdd  = "group_added"
	kPassword  = "password_changed"
	kCleared   = "log_cleared"
	kAuditOff  = "audit_changed"
	kClock     = "clock_changed"
	kLogStop   = "logging_stopped"
	kService   = "service_installed"
	kTask      = "task_created"
	kProcess   = "process"
	kScript    = "powershell"
	kMalware   = "malware"
	kAVOff     = "protection_off"
	kSudo      = "sudo"
	kSudoFail  = "sudo_fail"
	kBlock     = "fw_block"
	kAllow     = "fw_allow"
	kFile      = "file_changed"
	kStart     = "start_changed"
	kWeb       = "web"
	kCloud     = "cloud"
	kConfig    = "config_changed"
	kNewDev    = "new_device"
	kGateway   = "gateway_changed"
	kPort      = "port_opened"
	kWeaker    = "setting_weaker"
	kSoftware  = "software_changed"
	kWeak      = "known_weakness"
)

const maxMsg = 4000

// clean makes text from a device safe to keep: valid UTF-8, no control characters, not endless.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "…"
	}
	return s
}

// ip returns the address if s is one that says something, or "".
func ip(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	s, _, _ = strings.Cut(s, "%")
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
}

// ---- Windows events ------------------------------------------------------------

type winXML struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		}
		EventID  int
		Level    int
		Channel  string
		Computer string
		Record   uint64 `xml:"EventRecordID"`
		Time     struct {
			T string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	}
	EventData struct {
		Data []struct {
			Name string `xml:"Name,attr"`
			V    string `xml:",chardata"`
		}
	}
	UserData struct {
		Any []struct {
			Fields []struct {
				XMLName xml.Name
				V       string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	}
}

// parseWindows reads one event as Windows gives it (EvtRender's XML).
func parseWindows(raw string) (e Event, rec uint64, ok bool) {
	var x winXML
	if xml.Unmarshal([]byte(raw), &x) != nil || x.System.Time.T == "" {
		return
	}
	t, err := time.Parse(time.RFC3339Nano, x.System.Time.T)
	if err != nil {
		return
	}
	d, plain := map[string]string{}, []string{}
	for _, v := range x.EventData.Data {
		if v.Name != "" {
			d[v.Name] = strings.TrimSpace(v.V)
		} else if s := strings.TrimSpace(v.V); s != "" {
			plain = append(plain, s)
		}
	}
	for _, a := range x.UserData.Any {
		for _, f := range a.Fields {
			d[f.XMLName.Local] = strings.TrimSpace(f.V)
		}
	}
	id := x.System.EventID
	for k, v := range map[string]string{"Provider_Name": x.System.Provider.Name, "EventID": strconv.Itoa(id), "Channel": x.System.Channel, "Level": strconv.Itoa(x.System.Level), "Computer": x.System.Computer, "Data": strings.Join(plain, "\n")} {
		if d[k] == "" { // "The log was cleared" says which one in a field called Channel
			d[k] = v
		}
	}
	src := x.System.Channel
	if i := strings.LastIndex(src, "-"); i >= 0 && strings.Contains(src, "/") {
		src = strings.TrimSuffix(src[i+1:], "/Operational")
		if strings.Contains(x.System.Channel, "Defender") {
			src = "Defender"
		}
	}
	e = Event{T: t, Src: src, Kind: kOther, F: map[string]string{"event": strconv.Itoa(id)}}
	who := d["TargetUserName"]
	by := d["SubjectUserName"]
	keep := func(names ...string) {
		for _, n := range names {
			if v := d[n]; v != "" && v != "-" {
				e.F[n] = clean(v, 1500)
			}
		}
	}
	own := x.System.Provider.Name == win.OwnProvider && id == 1 && x.System.Record == 0 // Windows never writes the number 0
	if own {
		e.Kind, e.Msg = kCleared, "The "+src+" log starts over: its file was deleted or replaced"
	}
	switch x.System.Channel {
	case "Security":
		switch id {
		case 1102:
			e.Kind, e.User, e.Msg = kCleared, by, "The Security log was cleared by "+by
		case 4624:
			e.User, e.IP = who, ip(d["IpAddress"])
			kind := logonType(d["LogonType"])
			e.Msg = who + " signed in (" + kind + ")"
			keep("LogonType", "WorkstationName", "LogonProcessName")
			if realUser(who) && kind != "service" && kind != "scheduled task" {
				e.Kind = kLoginOK
			}
		case 4625:
			e.Kind, e.User, e.IP = kLoginFail, who, ip(d["IpAddress"])
			e.Msg = "Failed sign-in for " + who + " (" + logonType(d["LogonType"]) + ")"
			keep("LogonType", "WorkstationName", "SubStatus")
		case 4771: // a domain controller refused a password (0x18); it has no 4625 for that
			if d["Status"] == "0x18" {
				e.Kind, e.User, e.IP = kLoginFail, who, ip(d["IpAddress"])
				e.Msg = "Failed domain sign-in for " + who
			}
			keep("Status")
		case 4740:
			e.Kind, e.User, e.Msg = kLocked, who, "The account "+who+" was locked after too many wrong passwords"
		case 4720:
			e.Kind, e.User, e.Msg = kUserAdd, who, by+" created the account "+who
			if sid := d["TargetSid"]; strings.HasPrefix(sid, "S-1-5-21-") && reOwnAccount.MatchString(sid) {
				e.Kind = kOther // Windows makes these itself on its first day; nobody else can get these numbers
			}
		case 4616:
			// Windows keeps the time right as LOCAL SERVICE; that is no news, however far it was off.
			from, err1 := time.Parse(time.RFC3339Nano, d["PreviousTime"])
			to, err2 := time.Parse(time.RFC3339Nano, d["NewTime"])
			e.User, e.Msg = by, by+" set the clock"
			if by := to.Sub(from).Round(time.Minute); err1 == nil && err2 == nil && by.Abs() >= 10*time.Minute && d["SubjectUserSid"] != "S-1-5-19" {
				e.Kind = kClock
				e.Msg += map[bool]string{true: " ahead by ", false: " back by "}[by > 0] + howLong(by.Abs())
			}
			keep("PreviousTime", "NewTime", "ProcessName")
		case 4726:
			e.Kind, e.User, e.Msg = kUserDel, who, by+" deleted the account "+who
		case 4724:
			e.Kind, e.User, e.Msg = kPassword, who, by+" reset the password of "+who
		case 4728, 4732, 4756:
			e.Kind, e.User = kGroupAdd, by
			keep("MemberName", "MemberSid", "TargetSid")
			member := d["MemberName"]
			if member == "" || member == "-" {
				member = d["MemberSid"]
			}
			e.Msg = by + " added " + member + " to the group " + who
			// The Administrators group, Domain Admins and Enterprise Admins, whatever they are called in this language.
			if s := d["TargetSid"]; s == "S-1-5-32-544" || (strings.HasPrefix(s, "S-1-5-21-") && (strings.HasSuffix(s, "-512") || strings.HasSuffix(s, "-519"))) {
				e.Kind = kAdminAdd
			}
		case 4697:
			e.Kind, e.User, e.Msg = kService, by, by+" installed the service "+d["ServiceName"]
			e.F["path"] = clean(d["ServiceFileName"], 1500)
		case 4698:
			e.Kind, e.User, e.Msg = kTask, by, by+" created the scheduled task "+d["TaskName"]
			if m := reCommand.FindStringSubmatch(d["TaskContent"]); m != nil {
				e.F["path"] = clean(m[1], 1500)
			}
		case 4719:
			e.Kind, e.User, e.Msg = kAuditOff, by, by+" changed what Windows records in the Security log"
			if c := d["AuditPolicyChanges"]; c != "" && !strings.Contains(c, "8448") && !strings.Contains(c, "8450") {
				e.Kind, e.Msg = kOther, by+" had Windows record more in the Security log" // 8449 and 8451: added, not removed
			}
		case 4688:
			e.Kind, e.User = kProcess, by
			e.F["path"] = clean(d["NewProcessName"], 1500)
			keep("ParentProcessName")
			e.Msg = clean(d["CommandLine"], maxMsg)
			if e.Msg == "" {
				e.Msg = d["NewProcessName"]
			}
		}
	case "System":
		switch id {
		case 104:
			e.Kind, e.User = kCleared, by
			e.Msg = "The " + d["Channel"] + " log was cleared by " + by
		case 7045:
			e.Kind, e.Msg = kService, "A new service was installed: "+d["ServiceName"]
			e.F["path"] = clean(d["ImagePath"], 1500)
			keep("AccountName", "StartType")
		case 41:
			e.Msg = "Windows restarted without shutting down properly: a crash, a freeze or a power cut"
		case 6008:
			e.Msg = "The previous shutdown was unexpected"
			if len(plain) > 1 {
				e.Msg += " (" + plain[1] + " " + plain[0] + ")"
			}
		case 7023, 7024:
			e.Msg = "The service " + d["param1"] + " stopped with an error (" + strings.TrimPrefix(d["param2"], "%%") + ")"
		case 7000:
			e.Msg = "The service " + d["param1"] + " could not start (" + strings.TrimPrefix(d["param2"], "%%") + ")"
		}
	case "Microsoft-Windows-Sysmon/Operational":
		who := d["Image"]
		if who == "" {
			who = d["SourceImage"]
		}
		e.User = d["User"]
		switch id {
		case 1:
			e.Kind, e.Msg = kProcess, clean(d["CommandLine"], maxMsg)
			e.F["path"], e.F["ParentProcessName"] = clean(who, 1500), clean(d["ParentImage"], 1500)
			if e.Msg == "" {
				e.Msg = who
			}
		case 3:
			e.IP = ip(d["DestinationIp"])
			e.Msg = who + " connected to " + d["DestinationIp"] + " port " + d["DestinationPort"]
			if n := d["DestinationHostname"]; n != "" && n != "-" {
				e.Msg += " (" + n + ")"
			}
		case 22:
			e.Msg = who + " looked up " + d["QueryName"]
		default:
			if s, ok := sysmonSays[id]; ok {
				e.Msg = strings.TrimSpace(who + " " + s[0] + " " + d[s[1]])
			}
		}
	case "Microsoft-Windows-PowerShell/Operational":
		if id == 4104 {
			e.Kind, e.Msg = kScript, clean(d["ScriptBlockText"], maxMsg)
			keep("Path")
		}
	case "Microsoft-Windows-Windows Defender/Operational":
		name, path := d["Threat Name"], d["Path"]
		switch id {
		case 1006, 1116:
			e.Kind, e.Msg = kMalware, "Defender found "+name
		case 1007, 1117:
			e.Kind, e.Msg = kMalware, "Defender dealt with "+name+" ("+d["Action Name"]+")"
		case 5001:
			e.Kind, e.Msg = kAVOff, "Defender's real-time protection was turned off"
		case 5010, 5012:
			e.Kind, e.Msg = kAVOff, "Defender's malware scanning was turned off"
		}
		if path != "" {
			e.F["path"] = clean(path, 1500)
		}
		if e.Kind == kMalware {
			e.F["threat"] = clean(name, 200)
		}
	}
	if e.Msg == "" {
		var p []string
		for k, v := range d {
			switch k {
			case "Provider_Name", "EventID", "Channel", "Level", "Computer", "Data":
				continue
			}
			if v != "" && v != "-" && len(v) < 300 {
				p = append(p, k+"="+v)
			}
		}
		sort.Strings(p)
		e.Msg = x.System.Provider.Name + " event " + strconv.Itoa(id) + ": " + strings.Join(append(plain, p...), "  ")
	}
	e.Msg, e.User = clean(e.Msg, maxMsg), clean(e.User, 200)
	e.raw, e.channel, e.extra = d, x.System.Channel, !own && !worth(x.System.Channel, id, x.System.Level)
	return e, x.System.Record, true
}

// worth says whether an event is kept in any case. The rest is only read for the
// Sigma rules: a PC with Sysmon writes a million of those a day.
func worth(channel string, id, level int) bool {
	switch channel {
	case "Security":
		return slices.Contains([]int{1102, 4616, 4624, 4625, 4688, 4697, 4698, 4719, 4720, 4724, 4726, 4728, 4732, 4740, 4756, 4771}, id)
	case "System":
		return id == 104 || id == 7045 || level == 1 || level == 2
	case "Application":
		return level == 1 || level == 2
	case "Microsoft-Windows-PowerShell/Operational":
		return id == 4104
	case "Microsoft-Windows-Windows Defender/Operational":
		return slices.Contains([]int{1006, 1007, 1116, 1117, 5001, 5010, 5012}, id)
	case "Microsoft-Windows-Sysmon/Operational":
		return id == 1 || id == 3 || id == 22
	}
	return false
}

// sysmonSays: what the events of Sysmon are about, in words.
var sysmonSays = map[int][2]string{
	2: {"changed the date of a file", "TargetFilename"}, 6: {"A driver was loaded", "ImageLoaded"}, 7: {"loaded", "ImageLoaded"},
	8: {"started code inside another program", "TargetImage"}, 9: {"read the disk directly", "Device"}, 10: {"opened another program", "TargetImage"},
	11: {"made the file", "TargetFilename"}, 12: {"made or removed the setting", "TargetObject"}, 13: {"changed the setting", "TargetObject"}, 14: {"renamed the setting", "TargetObject"},
	15: {"made a file with a hidden part", "TargetFilename"}, 17: {"opened the pipe", "PipeName"}, 18: {"connected to the pipe", "PipeName"},
	23: {"deleted the file", "TargetFilename"}, 26: {"deleted the file", "TargetFilename"}, 29: {"made the program", "TargetFilename"},
}

// The Administrator, Guest, DefaultAccount and WDAGUtilityAccount that every Windows has.
var reOwnAccount = regexp.MustCompile(`-50[0134]$`)

func howLong(d time.Duration) string {
	unit, n := "minutes", int(d.Minutes())
	switch {
	case d >= 48*time.Hour:
		unit, n = "days", int(d.Hours()/24)
	case d >= 2*time.Hour:
		unit, n = "hours", int(d.Hours())
	}
	return strconv.Itoa(n) + " " + unit
}

var reCommand = regexp.MustCompile(`(?s)<Command>(.*?)</Command>`)

func realUser(u string) bool {
	return u != "" && u != "-" && !strings.HasSuffix(u, "$") && !strings.EqualFold(u, "SYSTEM") && u != "LOCAL SERVICE" && u != "NETWORK SERVICE" &&
		!strings.HasPrefix(u, "DWM-") && !strings.HasPrefix(u, "UMFD-") && u != "ANONYMOUS LOGON"
}

func logonType(s string) string {
	switch s {
	case "2":
		return "at the PC"
	case "3":
		return "over the network"
	case "4":
		return "scheduled task"
	case "5":
		return "service"
	case "7":
		return "unlock"
	case "8":
		return "over the network, password in clear text"
	case "9":
		return "run as another user"
	case "10":
		return "Remote Desktop"
	case "11":
		return "at the PC, offline"
	}
	return "type " + s
}

// ---- syslog --------------------------------------------------------------------

var (
	re5424 = regexp.MustCompile(`^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$`)
	re3164 = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d (?:\d{4} )?\d\d:\d\d:\d\d(?:\.\d+)?|\d{4}-\d\d-\d\dT\S+) (\S+) (.*)$`)
	reTag  = regexp.MustCompile(`^([A-Za-z][\w./-]{0,47})(?:\[(\d+)\])?: ?(.*)$`)
)

// parseSyslog reads one syslog message (RFC 5424, RFC 3164 or anything close).
// The time is when it arrived: the clocks of network devices are often wrong.
func parseSyslog(raw string, now time.Time) Event {
	s := clean(raw, 8000)
	e := Event{T: now, Src: "syslog", Kind: kOther, F: map[string]string{}}
	if strings.HasPrefix(s, "<") {
		if i := strings.IndexByte(s, '>'); i > 0 && i < 5 {
			if p, err := strconv.Atoi(s[1:i]); err == nil && p < 192 {
				e.F["level"] = strconv.Itoa(p % 8)
			}
			s = s[i+1:]
		}
	}
	tag := ""
	if m := re5424.FindStringSubmatch(s); m != nil {
		tag, s = m[3], strings.TrimPrefix(m[7], "\ufeff")
	} else {
		if m := re3164.FindStringSubmatch(s); m != nil {
			if s = m[3]; strings.HasSuffix(m[2], ":") { // pfSense and others leave their name out
				s = m[2] + " " + s
			}
		}
		if m := reTag.FindStringSubmatch(s); m != nil {
			tag, s = m[1], m[3]
		}
	}
	if tag != "" && tag != "-" {
		e.Src = clean(tag, 60)
	}
	e.Msg = clean(s, maxMsg)
	readText(&e)
	return e
}

// ---- Linux and network device messages -------------------------------------------

var (
	// Greedy on purpose: the name comes from whoever is trying to log in, and
	// could itself hold " from 1.2.3.4 port 1"; the real address is the last one.
	reSSHFail = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port \d+`)
	reSSHOK   = regexp.MustCompile(`^Accepted (\S+) for (.*) from (\S+) port \d+`)
	reSudo    = regexp.MustCompile(`^\s*(\S+) : (.*?)TTY=.*? ; (?:PWD=.*? ; )?USER=(\S+) ; (?:.*? ; )?COMMAND=(.*)$`)
	reTries   = regexp.MustCompile(`(\d+) incorrect password attempt`)
	reNewUser = regexp.MustCompile(`^new user: name=([^,]+)`)
	reDelUser = regexp.MustCompile(`^delete user '([^']+)'`)
	reToGroup = regexp.MustCompile(`^add '([^']+)' to group '([^']+)'`)
	reGpasswd = regexp.MustCompile(`user (\S+) added by (\S+) to group (\S+)`)
	rePasswd  = regexp.MustCompile(`password changed for (\S+)`)
	reCron    = regexp.MustCompile(`^\(([^)]+)\) (REPLACE|RELOAD) \(`)
	reSuFail  = regexp.MustCompile(`(?:FAILED SU \(to (\S+)\) (\S+)|authentication failure;.*\buser=(\S+))`)
	reLogStop = regexp.MustCompile(`^Stopped .*(rsyslog|syslog-ng|auditd|System Logging Service|Security Auditing Service|Security Audit Logging)`)
	reIPT     = regexp.MustCompile(`\bSRC=(\S+) DST=(\S+)`)
	reDPT     = regexp.MustCompile(`\bDPT=(\d+)`)
	reASA     = regexp.MustCompile(`(?i)\b(Deny|denied)\b.*?\bsrc [^:\s]+:([0-9a-fA-F.:]+)(?:/\d+)?.*?\bdst [^:\s]+:([0-9.]+)(?:/(\d+))?`)
	reACL     = regexp.MustCompile(`(?i)\b(denied|permitted) \S+ ([0-9.]+)(?:\((\d+)\))?.*?-> ([0-9.]+)(?:\((\d+)\))?`)
	reCiscoF  = regexp.MustCompile(`LOGIN_FAILED.*?\[user: ?([^\]]*)\].*?\[Source: ?([^\]]*)\]`)
	reCiscoS  = regexp.MustCompile(`LOGIN_SUCCESS.*?\[user: ?([^\]]*)\].*?\[Source: ?([^\]]*)\]`)
	reCiscoC  = regexp.MustCompile(`SYS-5-CONFIG_I: Configured from \S+ by (\S+)`)
	reKV      = regexp.MustCompile(`\b([A-Za-z_]+)=("[^"]*"|\S+)`)
	reRepeat  = regexp.MustCompile(`^message repeated (\d+) times: \[ ?(.*)\]$`)
	reDBFail  = regexp.MustCompile(`^(?:Bad password attempt for '(.*)'|Login attempt for nonexistent user|PAM password auth succeeded.*denied.*) from (\S+?)(?::\d+)?$`)
	reDBOK    = regexp.MustCompile(`^(Password|Pubkey|PAM password) auth succeeded for '(.*)' (?:with .* )?from (\S+?)(?::\d+)?$`)
	rePAM     = regexp.MustCompile(`authentication failure;.*\brhost=(\S+)(?:\s+user=(\S+))?`)
	reTikFail = regexp.MustCompile(`login failure for user (.*) from (\S+) via (\S+)`)
	reTikOK   = regexp.MustCompile(`\buser (\S+) logged in from (\S+) via (\S+)`)
	reNAS     = regexp.MustCompile(`User \[([^\]]*)\] from \[([^\]]*)\] (failed to|(?:logged|signed) in)`)
	adminGrp  = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true, "docker": true, "lxd": true}
)

// readText works out what a text message means, from the program that wrote it.
func readText(e *Event) {
	if x := reRepeat.FindStringSubmatch(e.Msg); x != nil {
		// rsyslog and others write "message repeated 5 times: [ ... ]" instead of
		// five lines. Read what is inside, and count it five times.
		whole := e.Msg
		e.Msg = x[2]
		readText(e)
		e.Msg = whole
		if e.F["n"] == "" {
			e.F["n"] = x[1]
		}
		return
	}
	m, prog := e.Msg, strings.ToLower(e.Src)
	set := func(k, u, addr string) { e.Kind, e.User, e.IP = k, clean(u, 200), ip(addr) }
	switch {
	case prog == "dropbear": // the SSH server of most routers and small devices
		if x := reDBFail.FindStringSubmatch(m); x != nil {
			set(kLoginFail, x[1], x[2])
			e.F["method"] = "password"
		} else if x := reDBOK.FindStringSubmatch(m); x != nil {
			set(kLoginOK, x[2], x[3])
			if e.F["method"] = "password"; x[1] == "Pubkey" {
				e.F["method"] = "publickey"
			}
		}
		return
	case strings.HasPrefix(prog, "sshd"):
		if x := reSSHFail.FindStringSubmatch(m); x != nil {
			set(kLoginFail, x[2], x[3])
			e.F["method"] = x[1]
		} else if x := reSSHOK.FindStringSubmatch(m); x != nil {
			set(kLoginOK, x[2], x[3])
			e.F["method"] = x[1]
		}
		return
	case prog == "sudo":
		if x := reSudo.FindStringSubmatch(m); x != nil {
			set(kSudo, x[1], "")
			e.F["as"], e.F["command"] = x[3], clean(x[4], 1500)
			if n := reTries.FindStringSubmatch(x[2]); n != nil {
				e.Kind, e.F["n"] = kSudoFail, n[1]
			} else if strings.Contains(x[2], "NOT in sudoers") || strings.Contains(x[2], "not allowed") {
				e.Kind, e.F["n"] = kSudoFail, "3"
			}
		}
		return
	case prog == "su" || prog == "login" || strings.HasPrefix(prog, "gdm"):
		if x := reSuFail.FindStringSubmatch(m); x != nil {
			u := x[1]
			if u == "" {
				u = x[3]
			}
			set(kLoginFail, u, "")
		}
		return
	case prog == "useradd" || prog == "adduser":
		if x := reNewUser.FindStringSubmatch(m); x != nil {
			set(kUserAdd, x[1], "")
		} else if x := reToGroup.FindStringSubmatch(m); x != nil {
			groupEvent(e, x[1], x[2])
		}
		return
	case prog == "userdel":
		if x := reDelUser.FindStringSubmatch(m); x != nil {
			set(kUserDel, x[1], "")
		}
		return
	case prog == "usermod":
		if x := reToGroup.FindStringSubmatch(m); x != nil {
			groupEvent(e, x[1], x[2])
		}
		return
	case prog == "gpasswd":
		if x := reGpasswd.FindStringSubmatch(m); x != nil {
			groupEvent(e, x[1], x[3])
		}
		return
	case prog == "passwd" || prog == "chpasswd":
		if x := rePasswd.FindStringSubmatch(m); x != nil {
			set(kPassword, x[1], "")
		}
		return
	case prog == "crontab":
		if x := reCron.FindStringSubmatch(m); x != nil && x[2] == "REPLACE" {
			set(kTask, x[1], "")
		}
		return
	case prog == "systemd":
		if reLogStop.MatchString(m) {
			e.Kind = kLogStop
		}
		return
	case prog == "filterlog": // pfSense, OPNsense
		readPF(e)
		return
	}
	fw := func(blocked bool, src, dst, port string) {
		e.Kind, e.IP = kAllow, ip(src)
		if blocked {
			e.Kind = kBlock
		}
		if dst = ip(dst); dst != "" {
			e.F["dst"] = dst
		}
		if port != "" {
			e.F["port"] = clean(port, 8)
		}
	}
	if x := reCiscoF.FindStringSubmatch(m); x != nil {
		set(kLoginFail, x[1], x[2])
	} else if x := reCiscoS.FindStringSubmatch(m); x != nil {
		set(kLoginOK, x[1], x[2])
	} else if x := reTikFail.FindStringSubmatch(m); x != nil { // MikroTik
		set(kLoginFail, x[1], x[2])
		e.F["method"] = clean(x[3], 40)
	} else if x := reTikOK.FindStringSubmatch(m); x != nil {
		set(kLoginOK, x[1], x[2])
		e.F["method"] = clean(x[3], 40)
	} else if x := reNAS.FindStringSubmatch(m); x != nil { // Synology
		if set(kLoginOK, x[1], x[2]); x[3] == "failed to" {
			e.Kind = kLoginFail
		}
	} else if x := rePAM.FindStringSubmatch(m); x != nil { // FTP, mail and other servers that use the system's logins
		set(kLoginFail, x[2], x[1])
	} else if x := reCiscoC.FindStringSubmatch(m); x != nil {
		set(kConfig, x[1], "")
	} else if x := reIPT.FindStringSubmatch(m); x != nil {
		port := ""
		if p := reDPT.FindStringSubmatch(m); p != nil {
			port = p[1]
		}
		up := strings.ToUpper(m)
		fw(strings.Contains(up, "BLOCK") || strings.Contains(up, "DROP") || strings.Contains(up, "DENY") || strings.Contains(up, "REJECT"), x[1], x[2], port)
	} else if x := reASA.FindStringSubmatch(m); x != nil {
		fw(true, x[2], x[3], x[4])
	} else if x := reACL.FindStringSubmatch(m); x != nil {
		fw(strings.EqualFold(x[1], "denied"), x[2], x[4], x[5])
	} else if strings.Contains(m, "=") {
		readKV(e, fw)
	}
}

func groupEvent(e *Event, user, group string) {
	e.Kind, e.User = kGroupAdd, clean(user, 200)
	e.F["group"] = clean(group, 100)
	if adminGrp[group] {
		e.Kind = kAdminAdd
	}
}

// readKV reads key=value logs: Fortinet, Sophos, WatchGuard and many others.
func readKV(e *Event, fw func(bool, string, string, string)) {
	kv := map[string]string{}
	for _, x := range reKV.FindAllStringSubmatch(e.Msg, 80) {
		kv[strings.ToLower(x[1])] = strings.Trim(x[2], `"`)
	}
	first := func(ks ...string) string {
		for _, k := range ks {
			if kv[k] != "" {
				return kv[k]
			}
		}
		return ""
	}
	src := first("srcip", "src_ip", "src", "sip")
	action := strings.ToLower(first("action", "act", "log_subtype", "disposition"))
	if u := first("user", "user_name"); u != "" && strings.Contains(action, "login-fail") { // Fortinet VPN
		e.Kind, e.User, e.IP = kLoginFail, clean(u, 200), ip(first("remip", "srcip", "src"))
		return
	}
	if u := first("user", "user_name"); u != "" && (action == "login" || kv["logdesc"] != "" && strings.Contains(strings.ToLower(kv["logdesc"]), "login")) {
		e.User, e.IP = clean(u, 200), ip(src)
		switch strings.ToLower(first("status", "result")) {
		case "failed", "failure":
			e.Kind = kLoginFail
		case "success", "successful":
			e.Kind = kLoginOK
		}
		return
	}
	if ip(src) == "" {
		return
	}
	switch action {
	case "deny", "denied", "drop", "dropped", "block", "blocked", "reject", "server-rst", "client-rst":
		fw(action != "server-rst" && action != "client-rst", src, first("dstip", "dst_ip", "dst", "dip"), first("dstport", "dst_port", "dport"))
	case "accept", "allow", "allowed", "pass", "close", "permit":
		fw(false, src, first("dstip", "dst_ip", "dst", "dip"), first("dstport", "dst_port", "dport"))
	}
}

func readPF(e *Event) {
	r := csv.NewReader(strings.NewReader(e.Msg))
	r.LazyQuotes = true
	f, err := r.Read()
	if err != nil || len(f) < 10 {
		return
	}
	src, dst, port := 18, 19, 21
	if f[8] == "6" {
		src, dst, port = 15, 16, 18
	} else if f[8] != "4" {
		return
	}
	if len(f) <= dst {
		return
	}
	e.Kind, e.IP = kAllow, ip(f[src])
	if f[6] == "block" || f[6] == "reject" {
		e.Kind = kBlock
	}
	e.F["dst"] = ip(f[dst])
	if len(f) > port {
		if _, err := strconv.Atoi(f[port]); err == nil {
			e.F["port"] = f[port]
		}
	}
}

// AgentLine is one log line as an agent sends it.
type AgentLine struct {
	T    time.Time `json:"t"`
	Prog string    `json:"prog"`
	UID  string    `json:"uid,omitempty"` // who wrote it, from the journal
	Msg  string    `json:"msg"`
	File string    `json:"file,omitempty"` // a watched file that changed
	XML  string    `json:"xml,omitempty"`  // a Windows event; nothing else is set then
	Act  string    `json:"act,omitempty"`  // with File: added, changed, deleted, updated, many
	New  string    `json:"new,omitempty"`  // for a setting: what it says now
	Old  string    `json:"old,omitempty"`  // and before
	Sum  string    `json:"sum,omitempty"`  // of a file: the first half of its SHA-256
	N    int       `json:"n,omitempty"`    // for many: how many files were changed or deleted

	Kind string            `json:"kind,omitempty"` // with F: what these parts are of, see package logfile
	F    map[string]string `json:"f,omitempty"`
}

func parseAgent(l AgentLine, now time.Time) Event {
	if l.XML != "" {
		if e, _, ok := parseWindows(l.XML); ok {
			if e.T.After(now.Add(5*time.Minute)) || e.T.Before(now.AddDate(0, 0, -30)) {
				e.T = now
			}
			return e
		}
		return Event{T: now, Src: "Windows", Kind: kOther, Msg: "An event that could not be read: " + clean(l.XML, 500), F: map[string]string{}}
	}
	if l.T.IsZero() || l.T.After(now.Add(5*time.Minute)) || l.T.Before(now.AddDate(0, 0, -30)) {
		l.T = now
	}
	e := Event{T: l.T, Src: clean(l.Prog, 60), Kind: kOther, Msg: clean(l.Msg, maxMsg), F: map[string]string{}}
	if l.Kind != "" && l.Kind != "text" && len(l.F) > 0 {
		return parseParts(l, e)
	}
	if l.File != "" {
		e.Src, e.Kind = "files", kFile
		e.F["path"] = clean(l.File, 500)
		if l.Prog == "folder" { // one that a person chose
			e.Src = "folder"
		} else if !strings.HasPrefix(l.File, "/") { // on Windows these are what starts by itself
			e.Kind = kStart
		}
		for k, v := range map[string]string{"act": clean(l.Act, 20), "now": clean(l.New, 1500), "before": clean(l.Old, 1500), "sum": clean(l.Sum, 64)} {
			if v != "" {
				e.F[k] = v
			}
		}
		if l.N > 0 {
			e.F["n"] = strconv.Itoa(l.N)
		}
		return e
	}
	// Any user can write a line that claims to come from sshd or sudo. The
	// journal knows who really wrote it: only believe root's.
	if l.UID == "" || l.UID == "0" {
		readText(&e)
	} else {
		e.F["written_by_uid"] = clean(l.UID, 12)
	}
	return e
}

// ownCode is about what PowerShell writes itself each time it loads one of Windows' modules
// (Get-NetAdapter and hundreds like it): a hundred pieces of code for one command, three
// quarters of all that was kept. Of each such script one line stays, that says so. It comes
// after the rules, so whoever makes a script look like one gets no further with it.
// The hub is locked.
func (h *Hub) ownCode(e *Event) (skip bool) {
	if e.Kind != kScript || e.raw == nil {
		return false
	}
	id, t := e.raw["ScriptBlockId"], e.raw["ScriptBlockText"]
	if id == "" {
		return false
	}
	id = e.Dev + "|" + id
	if h.written[id] {
		return true
	}
	if !strings.Contains(t, "__cmdletization_") && !reOwnCode.MatchString(t) {
		return false
	}
	if h.written == nil || len(h.written) > 5000 {
		h.written = map[string]bool{}
	}
	h.written[id] = true
	e.Msg = "PowerShell loaded one of its own modules. The code it writes for that isn't kept."
	return false
}

var reOwnCode = regexp.MustCompile(`^#requires -version 3\.0\s+try \{ Microsoft\.PowerShell\.Core\\Set-StrictMode -Off \} catch \{ \}\s+\$script:MyModule = \$MyInvocation`)

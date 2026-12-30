package main

// The tables KQL searches can use. They carry the names and columns that
// Microsoft Sentinel uses for the same kind of log, so a search written here
// reads the same there. They are views: the logs themselves are kept once.

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"elucetic-watch/kql"
)

// Each gives the events in the period, newest first, until emit says no.
// quick may rule a raw line out before it is taken apart.
func (s *Store) Each(from, to time.Time, quick func(line []byte) bool, emit func(e *Event) bool) error {
	s.mu.Lock()
	ring, all := s.ring, s.all
	var files []string
	if !all {
		files = s.files()
	}
	s.mu.Unlock()
	in := func(e *Event) bool { return !e.T.Before(from) && (to.IsZero() || !e.T.After(to)) }
	for i := len(ring) - 1; i >= 0; i-- {
		if in(&ring[i]) && !emit(&ring[i]) {
			return nil
		}
	}
	if len(ring) == 0 {
		return nil
	}
	first, more := ring[0].ID, true
	for _, n := range files {
		if d, err := time.ParseInLocation("2006-01-02", reDay.FindStringSubmatch(n)[1], time.Local); err == nil && !from.IsZero() && d.AddDate(0, 0, 2).Before(from) {
			break
		}
		err := backwards(filepath.Join(s.dir, n), func(line []byte) bool {
			if id, ok := lineID(line); (ok && id >= first) || (quick != nil && !quick(line)) {
				return true
			}
			if t, ok := lineTime(line); ok && (t.Before(from) || (!to.IsZero() && t.After(to))) {
				return true
			}
			var e Event
			if json.Unmarshal(line, &e) == nil && e.ID > 0 && e.ID < first && in(&e) {
				more = emit(&e)
			}
			return more
		})
		if err != nil || !more {
			return err
		}
	}
	return nil
}

// lineTime reads the time that follows the number: {"id":123,"t":"...". Most
// searches are about the last day, and this is much quicker than reading a whole line.
func lineTime(line []byte) (time.Time, bool) {
	_, rest, ok := bytes.Cut(line[:min(len(line), 90)], []byte(`,"t":"`))
	if !ok {
		return time.Time{}, false
	}
	s, _, ok := bytes.Cut(rest, []byte{'"'})
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, string(s))
	return t, err == nil
}

func cols(s string) (out []kql.Col) {
	for _, c := range strings.Fields(s) {
		n, t, _ := strings.Cut(c, ":")
		if t == "" {
			t = "string"
		}
		out = append(out, kql.Col{Name: n, Type: t})
	}
	return
}

func anyOf(marks ...string) func([]byte) bool {
	var m [][]byte
	for _, x := range marks {
		m = append(m, []byte(x))
	}
	return func(line []byte) bool {
		for _, x := range m {
			if bytes.Contains(line, x) {
				return true
			}
		}
		return false
	}
}

func kinds(ks ...string) (func([]byte) bool, map[string]bool) {
	m, marks := map[string]bool{}, []string{}
	for _, k := range ks {
		m[k] = true
		marks = append(marks, `"kind":"`+k+`"`)
	}
	return anyOf(marks...), m
}

func number(s string) any {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return nil
}

func fields(f map[string]string) any {
	m := make(map[string]any, len(f))
	for k, v := range f {
		m[k] = v
	}
	return m
}

func lastPart(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, `"`) {
		p, _, _ = strings.Cut(p[1:], `"`)
	} else if !strings.Contains(p, `\`) {
		p, _, _ = strings.Cut(p, " ")
	}
	return p[strings.LastIndexAny(p, `\/`)+1:]
}

var levels = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

// tables puts the tables together, with the devices' names as they are now.
func (h *Hub) tables() []*kql.Table {
	h.mu.Lock()
	names := map[string]string{}
	type beat struct {
		at             time.Time
		name, ip, kind string
		hl             Health
	}
	var beats []beat
	for id, d := range h.devs {
		names[id] = d.Name
		b := beat{at: d.Last, name: d.Name, ip: d.IP, kind: d.Kind}
		if d.Health != nil {
			b.hl = *d.Health
		}
		if !d.Last.IsZero() {
			beats = append(beats, b)
		}
	}
	type row struct {
		a Alert
		r Rule
	}
	var alerts []row
	for i := len(h.alerts) - 1; i >= 0; i-- {
		x := row{a: *h.alerts[i]}
		if r := h.rule(x.a.Rule); r != nil {
			x.r = *r
		}
		alerts = append(alerts, x)
	}
	facts := map[string]*record{}
	for id, r := range h.facts {
		facts[id] = r
	}
	fine := map[string]bool{}
	for _, x := range h.set.Accepted {
		fine[x.Dev+" "+x.Check] = true
	}
	h.mu.Unlock()
	holes := map[string][]weakRow{}
	h.weak.mu.Lock()
	for id, rows := range h.weak.rows { // the rows are never changed, only replaced
		holes[id] = rows
	}
	h.weak.mu.Unlock()
	name := func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return "Removed device"
	}
	logs := func(quick func([]byte) bool, take func(e *Event) []any) func(time.Time, time.Time, func([]any) bool) error {
		return func(from, to time.Time, emit func([]any) bool) error {
			return h.store.Each(from, to, quick, func(e *Event) bool {
				if r := take(e); r != nil {
					return emit(r)
				}
				return true
			})
		}
	}
	signs, isSign := kinds(kLoginOK, kLoginFail)
	fw, isFw := kinds(kBlock, kAllow)
	procs, isProc := kinds(kProcess, kScript, kSudo, kSudoFail)
	return []*kql.Table{
		{Name: "SecurityEvent", What: "Windows' Security log: logins, accounts, services, programs", Cols: cols("TimeGenerated:datetime Computer EventID:long Activity Account IpAddress LogonType:long WorkstationName Process CommandLine ParentProcessName Fields:dynamic"),
			Scan: logs(anyOf(`"src":"Security"`), func(e *Event) []any {
				if e.Src != "Security" || e.F["event"] == "" {
					return nil
				}
				line := ""
				if e.Kind == kProcess {
					line = e.Msg
				}
				return []any{e.T, name(e.Dev), number(e.F["event"]), e.Msg, e.User, e.IP, number(e.F["LogonType"]), e.F["WorkstationName"], e.F["path"], line, e.F["ParentProcessName"], fields(e.F)}
			})},
		{Name: "Event", What: "Every other Windows log: System, PowerShell, Defender", Cols: cols("TimeGenerated:datetime Computer EventLog EventID:long RenderedDescription UserName Fields:dynamic"),
			Scan: logs(anyOf(`"event":"`), func(e *Event) []any {
				if e.Src == "Security" || e.F["event"] == "" {
					return nil
				}
				return []any{e.T, name(e.Dev), e.Src, number(e.F["event"]), e.Msg, e.User, fields(e.F)}
			})},
		{Name: "Syslog", What: "Linux computers, routers, switches and firewalls", Cols: cols("TimeGenerated:datetime Computer ProcessName SeverityLevel SyslogMessage UserName HostIP Fields:dynamic"),
			Scan: logs(nil, func(e *Event) []any {
				if e.F["event"] != "" {
					return nil
				}
				lv := ""
				if n, ok := number(e.F["level"]).(int64); ok && n >= 0 && n < 8 {
					lv = levels[n]
				}
				return []any{e.T, name(e.Dev), e.Src, lv, e.Msg, e.User, e.IP, fields(e.F)}
			})},
		{Name: "SigninLogs", What: "Logins on every device, worked and failed. ResultType \"0\" means it worked", Cols: cols("TimeGenerated:datetime Computer UserPrincipalName IPAddress ResultType ResultDescription AppDisplayName Fields:dynamic"),
			Scan: logs(signs, func(e *Event) []any {
				if !isSign[e.Kind] {
					return nil
				}
				code, what := "0", "Success"
				if e.Kind == kLoginFail {
					code, what = "50126", "Invalid username or password"
				}
				how := e.Src
				if t := e.F["LogonType"]; t != "" {
					how = "Windows, " + logonType(t)
				}
				return []any{e.T, name(e.Dev), e.User, e.IP, code, what, how, fields(e.F)}
			})},
		{Name: "CommonSecurityLog", What: "What firewalls let through and stopped", Cols: cols("TimeGenerated:datetime Computer DeviceAction SourceIP DestinationIP DestinationPort:long Message"),
			Scan: logs(fw, func(e *Event) []any {
				if !isFw[e.Kind] {
					return nil
				}
				act := "Allow"
				if e.Kind == kBlock {
					act = "Deny"
				}
				return []any{e.T, name(e.Dev), act, e.IP, e.F["dst"], number(e.F["port"]), e.Msg}
			})},
		{Name: "DeviceProcessEvents", What: "Programs, PowerShell and sudo commands", Cols: cols("TimeGenerated:datetime DeviceName AccountName FileName ProcessCommandLine InitiatingProcessFileName ActionType"),
			Scan: logs(procs, func(e *Event) []any {
				if !isProc[e.Kind] {
					return nil
				}
				file, line, act := lastPart(e.F["path"]), e.Msg, "ProcessCreated"
				switch e.Kind {
				case kScript:
					file, act = "powershell.exe", "PowerShellCommand"
				case kSudo, kSudoFail:
					if file, line, act = lastPart(e.F["command"]), e.F["command"], "SudoCommand"; e.Kind == kSudoFail {
						act = "SudoRefused"
					}
				}
				return []any{e.T, name(e.Dev), e.User, file, line, lastPart(e.F["ParentProcessName"]), act}
			})},
		{Name: "SecurityAlert", What: "The alerts Watch raised", Cols: cols("TimeGenerated:datetime AlertName AlertSeverity Status Computer Description Techniques Occurrences:long StartTime:datetime EndTime:datetime Classification SystemAlertId"),
			Scan: func(from, to time.Time, emit func([]any) bool) error {
				for _, x := range alerts {
					st := map[string]string{"open": "New", "closed": "Resolved"}[x.a.Status]
					if !emit([]any{x.a.Last, x.a.Title, []string{"", "Low", "Medium", "High", "Critical"}[max(0, min(4, x.a.Sev))], st, name(x.a.Dev), x.r.Name, x.r.Attack, int64(x.a.Count), x.a.First, x.a.Last, x.a.Reason, x.a.ID}) {
						break
					}
				}
				return nil
			}},
		{Name: "Heartbeat", What: "The devices, and when each was last heard from", Cols: cols("TimeGenerated:datetime Computer ComputerIP OSType Category CpuPercent:long MemoryPercent:long DiskPercent:long"),
			Scan: func(from, to time.Time, emit func([]any) bool) error {
				for _, b := range beats {
					r := []any{b.at, b.name, b.ip, b.hl.OS, map[string]string{"local": "This PC", "agent": "Agent", "syslog": "Syslog", "cloud": "Cloud", "demo": "Practice"}[b.kind], nil, nil, nil}
					if b.hl.Uptime > 0 {
						r[5], r[6], r[7] = int64(b.hl.CPU), int64(b.hl.Mem), int64(b.hl.Disk)
					}
					if !emit(r) {
						break
					}
				}
				return nil
			}},
		{Name: "DeviceTvmSoftwareInventory", What: "The software on each device, as it is now", Cols: cols("TimeGenerated:datetime DeviceName OSPlatform SoftwareVendor SoftwareName SoftwareVersion"),
			Scan: snapshot(facts, func(id string, r *record, emit func(...any) bool) {
				for _, s := range r.Facts.Software {
					if !emit(r.At, name(id), r.Facts.OS, s.Maker, s.Name, s.Version) {
						return
					}
				}
			})},
		{Name: "DeviceTvmSoftwareVulnerabilities", What: "Known weaknesses (CVEs) in the software of each device, as it is now", Cols: cols("TimeGenerated:datetime DeviceName OSPlatform SoftwareName SoftwareVersion CveId VulnerabilitySeverityLevel CvssScore:real IsExploited:bool RecommendedSecurityUpdate"),
			Scan: snapshot(facts, func(id string, r *record, emit func(...any) bool) {
				for _, w := range holes[id] {
					for _, x := range w.Holes {
						if !emit(r.At, name(id), r.Facts.OS, w.Name, w.Version, x.ID, severity(x.Score), x.Score, x.Used, x.Fixed) {
							return
						}
					}
				}
			})},
		{Name: "DeviceTvmSecureConfigurationAssessment", What: "The checks of each device's settings. IsCompliant is empty when a setting could not be read", Cols: cols("TimeGenerated:datetime DeviceName OSPlatform ConfigurationId ConfigurationName ConfigurationImpact:long IsCompliant:bool IsAccepted:bool"),
			Scan: snapshot(facts, func(id string, r *record, emit func(...any) bool) {
				for _, c := range r.Facts.results() {
					var ok any
					if c.Result != unknown {
						ok = c.Result == good
					}
					if !emit(r.At, name(id), r.Facts.OS, c.ID, c.Name, int64(c.Sev), ok, fine[id+" "+c.ID]) {
						return
					}
				}
			})},
		{Name: "DeviceOpenPorts", What: "TCP ports each device listens on. Only in Watch, not in Sentinel", Cols: cols("TimeGenerated:datetime DeviceName LocalIP LocalPort:long FileName IsExposed:bool"),
			Scan: snapshot(facts, func(id string, r *record, emit func(...any) bool) {
				for _, p := range r.Facts.Ports {
					if !emit(r.At, name(id), p.Addr, int64(p.Port), p.Prog, p.open()) {
						return
					}
				}
			})},
		{Name: "WatchLogs", What: "Every log line from everywhere, the way Watch keeps it", Cols: cols("TimeGenerated:datetime Computer Source Kind User IP Message Fields:dynamic"),
			Scan: logs(nil, func(e *Event) []any {
				return []any{e.T, name(e.Dev), e.Src, e.Kind, e.User, e.IP, e.Msg, fields(e.F)}
			})},
	}
}

// snapshot is a table of how things are now, for the devices looked at in the period.
func snapshot(facts map[string]*record, each func(id string, r *record, emit func(...any) bool)) func(time.Time, time.Time, func([]any) bool) error {
	return func(from, to time.Time, emit func([]any) bool) error {
		more := true
		for id, r := range facts {
			if !more {
				break
			}
			if r.At.Before(from) || (!to.IsZero() && r.At.After(to)) {
				continue
			}
			each(id, r, func(row ...any) bool { more = emit(row); return more })
		}
		return nil
	}
}

// severity is what CVSS calls a score.
func severity(s float64) string {
	switch {
	case s >= 9:
		return "Critical"
	case s >= 7:
		return "High"
	case s >= 4:
		return "Medium"
	case s > 0:
		return "Low"
	}
	return ""
}

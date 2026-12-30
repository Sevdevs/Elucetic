package sigma

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// The logs a rule can be about.
const (
	Programs      = "programs"       // programs that start: Sysmon 1, or 4688 from the Security log
	Sysmon        = "sysmon"         // everything else Sysmon writes
	Linux         = "linux"          // system messages of Linux computers
	Cisco         = "cisco"          // messages of Cisco devices
	win           = "win:"           // and then the name of a Windows log
	LinuxPrograms = "linux-programs" // programs that start on Linux, from its audit log
	LinuxAudit    = "linux-audit"    // the same records, for rules about the audit log itself
	Web           = "web"            // the access logs of web servers
	Cloud         = "cloud:"         // and then which one, as package logfile calls it
)

type place struct {
	log string
	ids map[string]bool
}

func ids(n ...int) map[string]bool {
	m := map[string]bool{}
	for _, x := range n {
		m[strconv.Itoa(x)] = true
	}
	return m
}

const ps = "Microsoft-Windows-PowerShell/Operational"

var windows = map[string]place{ // by category
	"process_creation":          {Programs, nil},
	"file_change":               {Sysmon, ids(2)},
	"network_connection":        {Sysmon, ids(3)},
	"sysmon_status":             {Sysmon, ids(4, 16)},
	"process_termination":       {Sysmon, ids(5)},
	"driver_load":               {Sysmon, ids(6)},
	"image_load":                {Sysmon, ids(7)},
	"create_remote_thread":      {Sysmon, ids(8)},
	"raw_access_thread":         {Sysmon, ids(9)},
	"process_access":            {Sysmon, ids(10)},
	"file_event":                {Sysmon, ids(11)},
	"registry_add":              {Sysmon, ids(12)},
	"registry_delete":           {Sysmon, ids(12)},
	"registry_set":              {Sysmon, ids(13)},
	"registry_event":            {Sysmon, ids(12, 13, 14)},
	"create_stream_hash":        {Sysmon, ids(15)},
	"pipe_created":              {Sysmon, ids(17, 18)},
	"wmi_event":                 {Sysmon, ids(19, 20, 21)},
	"dns_query":                 {Sysmon, ids(22)},
	"file_delete":               {Sysmon, ids(23, 26)},
	"process_tampering":         {Sysmon, ids(25)},
	"file_block_executable":     {Sysmon, ids(27)},
	"file_block_shredding":      {Sysmon, ids(28)},
	"file_executable_detected":  {Sysmon, ids(29)},
	"sysmon_error":              {Sysmon, ids(255)},
	"ps_module":                 {win + ps, ids(4103)},
	"ps_script":                 {win + ps, ids(4104)},
	"ps_classic_start":          {win + "Windows PowerShell", ids(400)},
	"ps_classic_provider_start": {win + "Windows PowerShell", ids(600)},
}

var services = map[string]string{ // the names Sigma has for the logs of Windows
	"security":                             "Security",
	"system":                               "System",
	"application":                          "Application",
	"powershell":                           ps,
	"powershell-classic":                   "Windows PowerShell",
	"windefend":                            "Microsoft-Windows-Windows Defender/Operational",
	"taskscheduler":                        "Microsoft-Windows-TaskScheduler/Operational",
	"bits-client":                          "Microsoft-Windows-Bits-Client/Operational",
	"dns-client":                           "Microsoft-Windows-DNS-Client/Operational",
	"dns-server":                           "DNS Server",
	"codeintegrity-operational":            "Microsoft-Windows-CodeIntegrity/Operational",
	"firewall-as":                          "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
	"appxdeployment-server":                "Microsoft-Windows-AppXDeploymentServer/Operational",
	"security-mitigations":                 "Microsoft-Windows-Security-Mitigations/KernelMode",
	"terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
	"diagnosis-scripted":                   "Microsoft-Windows-Diagnosis-Scripted/Operational",
	"ntlm":                                 "Microsoft-Windows-NTLM/Operational",
	"smbclient-security":                   "Microsoft-Windows-SmbClient/Security",
	"smbclient-connectivity":               "Microsoft-Windows-SmbClient/Connectivity",
	"wmi":                                  "Microsoft-Windows-WMI-Activity/Operational",
	"openssh":                              "OpenSSH/Operational",
	"printservice-admin":                   "Microsoft-Windows-PrintService/Admin",
	"printservice-operational":             "Microsoft-Windows-PrintService/Operational",
	"msexchange-management":                "MSExchange Management",
	"applocker":                            "Microsoft-Windows-AppLocker/EXE and DLL",
	"certificateservicesclient-lifecycle-system": "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
	"iis-configuration":                          "Microsoft-IIS-Configuration/Operational",
	"shell-core":                                 "Microsoft-Windows-Shell-Core/Operational",
	"lsa-server":                                 "Microsoft-Windows-LSA/Operational",
	"driver-framework":                           "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
	"vhdmp":                                      "Microsoft-Windows-VHDMP-Operational",
}

func where(s Source) (place, bool) {
	switch s.Product {
	case "windows":
		if s.Service == "sysmon" {
			return place{Sysmon, nil}, true
		}
		if s.Service != "" {
			n, ok := services[s.Service]
			return place{win + n, nil}, ok
		}
		p, ok := windows[s.Category]
		return p, ok
	case "linux":
		switch {
		case s.Category == "process_creation":
			return place{LinuxPrograms, nil}, true
		case s.Service == "auditd":
			return place{LinuxAudit, nil}, true
		}
		return place{Linux, nil}, s.Category == ""
	case "aws", "okta", "github", "bitbucket":
		return place{Cloud + s.Product, nil}, s.Category == ""
	case "gcp":
		return place{Cloud + "gcp", nil}, s.Service == "gcp.audit"
	case "m365":
		return place{Cloud + "m365", nil}, s.Service == "audit"
	case "azure":
		n, ok := map[string]string{"signinlogs": "signin", "auditlogs": "audit", "activitylogs": "activity", "riskdetection": "risk", "pim": "risk"}[s.Service]
		return place{Cloud + "azure-" + n, nil}, ok
	case "":
		return place{Web, nil}, s.Category == "webserver"
	case "cisco":
		return place{Cisco, nil}, s.Service != "duo"
	}
	return place{}, false
}

// Windows makes the event of a Windows log ready for the rules. There may be two:
// Sysmon's "a program started" is also an ordinary Sysmon event.
func Windows(channel string, f map[string]string) []*Event {
	if channel != "Security" && channel != "Microsoft-Windows-Sysmon/Operational" {
		var all []string
		for k, v := range f {
			switch k {
			case "EventID", "Provider_Name", "Channel", "Level", "Computer":
				continue
			}
			all = append(all, v)
			if strings.Contains(k, " ") { // Defender's "Threat Name" is ThreatName in the rules
				f[strings.ReplaceAll(k, " ", "")] = v
			}
		}
		f["Data"] = strings.Join(all, "\n") // some rules look anywhere in the event
	}
	switch id := f["EventID"]; {
	case channel == "Microsoft-Windows-Sysmon/Operational":
		if id == "1" {
			return []*Event{{Log: Programs, Fields: f}, {Log: Sysmon, Fields: f}}
		}
		return []*Event{{Log: Sysmon, Fields: f}}
	case channel == "Security" && id == "4688":
		return []*Event{{Log: win + channel, Fields: f}, {Log: Programs, Fields: started(f)}}
	}
	return []*Event{{Log: win + channel, Fields: f}}
}

// started gives Windows' own "a program started" the names Sysmon uses.
func started(f map[string]string) map[string]string {
	m := map[string]string{}
	for k, v := range f {
		m[k] = v
	}
	set := func(to, from string) {
		if v := f[from]; v != "" && v != "-" {
			m[to] = v
		}
	}
	set("Image", "NewProcessName")
	set("ParentImage", "ParentProcessName")
	if m["CommandLine"] == "" { // Windows only writes it when it is told to
		delete(m, "CommandLine")
	}
	u, d := "SubjectUserName", "SubjectDomainName"
	if v := f["TargetUserName"]; v != "" && v != "-" {
		u, d = "TargetUserName", "TargetDomainName"
	}
	if f[u] != "" {
		m["User"] = strings.TrimPrefix(f[d]+`\`+f[u], `\`)
	}
	if f["SubjectUserSid"] == "S-1-5-18" && u == "SubjectUserName" {
		m["User"] = `NT AUTHORITY\SYSTEM`
	}
	if l := map[string]string{"S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-8448": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System"}[f["MandatoryLabel"]]; l != "" {
		m["IntegrityLevel"] = l
	}
	return m
}

// Program gives a program that started on Linux to the rules about programs and to
// the ones about the audit log.
func Program(f map[string]string) []*Event {
	a := map[string]string{"type": "EXECVE", "exe": f["Image"], "comm": f["Image"][strings.LastIndex(f["Image"], "/")+1:]}
	for k, v := range f {
		if strings.HasPrefix(k, "a") && len(k) < 4 {
			a[k] = v
		}
	}
	return []*Event{{Log: LinuxPrograms, Fields: f}, {Log: LinuxAudit, Fields: a, Text: f["CommandLine"]}, {Log: Linux, Text: f["CommandLine"]}}
}

// Visit gives a request to a web server, also as it reads after decoding: attackers
// write ../ as %2e%2e%2f.
func Visit(f map[string]string) []*Event {
	out := []*Event{{Log: Web, Fields: f}}
	d := map[string]string{}
	changed := false
	for k, v := range f {
		d[k] = v
		if strings.HasPrefix(k, "cs-uri") || k == "c-uri" {
			for range 2 {
				if x, err := url.PathUnescape(strings.ReplaceAll(d[k], "+", " ")); err == nil && x != d[k] {
					d[k], changed = strings.ToValidUTF8(x, "?"), true
				}
			}
		}
	}
	if changed {
		out = append(out, &Event{Log: Web, Fields: d})
	}
	return out
}

// InCloud: the services write the same name in different ways, so names are in small letters.
func InCloud(kind string, f map[string]string, text string) *Event {
	m := map[string]string{}
	for k, v := range f {
		m[strings.ToLower(k)] = v
	}
	return &Event{Log: Cloud + kind, Fields: m, Text: text}
}

// Set is many rules, sorted by the log they need.
type Set struct {
	Rules []*Rule
	by    map[string][]*Rule
}

func NewSet(rs []*Rule) *Set {
	s := &Set{Rules: rs, by: map[string][]*Rule{}}
	for _, r := range rs {
		s.by[r.Log] = append(s.by[r.Log], r)
	}
	for _, l := range s.by { // the most serious first
		sort.SliceStable(l, func(i, j int) bool { return l[i].Level > l[j].Level })
	}
	return s
}

// Find gives the rules that match, the most serious first.
func (s *Set) Find(e *Event) (out []*Rule) {
	for _, r := range s.by[e.Log] {
		if r.cond(e) == yes {
			out = append(out, r)
		}
	}
	return
}

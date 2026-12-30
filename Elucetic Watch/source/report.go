package main

// The report for an audit: what Watch can see, sorted by what a standard asks for. It
// is evidence for the technical part, never a certificate, and it says so.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type Control struct {
	Ref, Name string
	Topics    []string
}

type Standard struct {
	ID, Name string
	Controls []Control
	Other    []string // what no program can tell
}

var standards = []Standard{
	{"iso27001", "ISO/IEC 27001:2022, Annex A", []Control{
		{"A.5.9", "Inventory of information and other associated assets", []string{"inventory"}},
		{"A.5.15", "Access control", []string{"access"}},
		{"A.5.17", "Authentication information", []string{"passwords"}},
		{"A.5.24 to A.5.26", "Managing and responding to incidents", []string{"incident"}},
		{"A.8.1", "User endpoint devices", []string{"access", "malware", "crypto"}},
		{"A.8.7", "Protection against malware", []string{"malware"}},
		{"A.8.8", "Management of technical vulnerabilities", []string{"patch"}},
		{"A.8.9", "Configuration management", []string{"config"}},
		{"A.8.15", "Logging", []string{"logging"}},
		{"A.8.16", "Monitoring activities", []string{"monitoring"}},
		{"A.8.20", "Networks security", []string{"network"}},
		{"A.8.24", "Use of cryptography", []string{"crypto"}},
	}, []string{"Policies, risk assessment and the Statement of Applicability", "Suppliers and contracts", "Awareness and training", "Buildings and physical security", "Backups and whether they can be restored", "Internal audit and management review"}},
	{"pci", "PCI DSS 4.0.1", []Control{
		{"1", "Network security controls", []string{"network"}},
		{"2", "Secure configurations", []string{"config"}},
		{"4", "Strong cryptography on open networks", []string{"crypto"}},
		{"5", "Protection from malicious software", []string{"malware"}},
		{"6.3", "Security vulnerabilities are identified and addressed", []string{"patch"}},
		{"7", "Access by business need to know", []string{"access"}},
		{"8", "Users are identified and authenticated", []string{"passwords"}},
		{"10", "Logging and monitoring of all access", []string{"logging", "monitoring"}},
		{"11.5", "Intrusions and unexpected file changes are detected", []string{"monitoring", "files"}},
		{"12.10", "Suspected incidents are responded to", []string{"incident"}},
	}, []string{"Which systems are in scope", "Requirement 3: where card data is stored", "Requirement 9: physical access", "Requirement 11.3: scans by an approved vendor, and penetration tests", "Policies and yearly reviews"}},
	{"cis", "CIS Critical Security Controls 8", []Control{
		{"1 and 2", "Inventory of devices and software", []string{"inventory"}},
		{"3", "Data protection", []string{"crypto"}},
		{"4", "Secure configuration", []string{"config", "network"}},
		{"5 and 6", "Accounts and access control", []string{"access", "passwords"}},
		{"7", "Continuous vulnerability management", []string{"patch"}},
		{"8", "Audit log management", []string{"logging"}},
		{"10", "Malware defences", []string{"malware"}},
		{"13", "Network monitoring and defence", []string{"monitoring"}},
		{"17", "Incident response management", []string{"incident"}},
	}, []string{"9: e-mail and web browser protections", "11: data recovery", "14: awareness and training", "15: service providers", "16: safety of your own software", "18: penetration testing"}},
	{"nist", "NIST Cybersecurity Framework 2.0", []Control{
		{"ID.AM", "Asset management", []string{"inventory"}},
		{"ID.RA", "Risk assessment: vulnerabilities", []string{"patch"}},
		{"PR.AA", "Identity, authentication and access control", []string{"access", "passwords"}},
		{"PR.DS", "Data security", []string{"crypto"}},
		{"PR.PS", "Platform security", []string{"config", "malware", "logging"}},
		{"PR.IR", "Technology infrastructure resilience", []string{"network"}},
		{"DE.CM", "Continuous monitoring", []string{"monitoring", "files"}},
		{"RS.MA", "Incident management", []string{"incident"}},
	}, []string{"GV: governance, roles and supply chain", "PR.AT: awareness and training", "RC: recovery"}},
	{"popia", "POPIA section 19, and GDPR article 32", []Control{
		{"s19(1), Art. 32(1)(a)", "Personal information is kept confidential: encryption", []string{"crypto"}},
		{"s19(1), Art. 32(1)(b)", "Only those who need it get in", []string{"access", "passwords"}},
		{"s19(2)(a), Art. 32(2)", "Foreseeable risks are found", []string{"patch", "inventory"}},
		{"s19(2)(b), Art. 32(1)(b)", "Safeguards against those risks are kept up", []string{"malware", "network", "config"}},
		{"s19(2)(c), Art. 32(1)(d)", "It is checked regularly that they work", []string{"monitoring", "logging"}},
		{"s22, Art. 33", "A breach is noticed and can be reported", []string{"incident"}},
	}, []string{"Why personal information is held, and for how long", "The Information Officer, and the register of processing", "Agreements with operators (processors)", "Requests of the people it is about"}},
}

type gap struct {
	Dev  string `json:"dev"`
	What string `json:"what"`
	Fix  string `json:"fix"`
	Sev  int    `json:"sev"`
}

type finding struct {
	state string // met, partly, open, unknown
	seen  []string
	gaps  []gap
}

type reportRow struct {
	Ref   string   `json:"ref"`
	Name  string   `json:"name"`
	State string   `json:"state"`
	Seen  []string `json:"seen"`
	Gaps  []gap    `json:"gaps"`
}

func many(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

var topicNames = map[string]string{"access": "who gets in", "passwords": "passwords and sign-in", "network": "network and firewall", "malware": "malware protection", "patch": "updates", "logging": "what is written down", "crypto": "encryption", "config": "safe settings"}

// Audit puts one together. strict counts the stricter checks as well.
func (h *Hub) Audit(std string, days int, strict bool, now time.Time) (map[string]any, error) {
	var s *Standard
	for i := range standards {
		if standards[i].ID == std {
			s = &standards[i]
		}
	}
	if s == nil {
		return nil, errors.New("choose a standard")
	}
	days = min(max(days, 1), 366)
	from := now.AddDate(0, 0, -days)
	weakness := h.Weak()
	h.mu.Lock()
	defer h.mu.Unlock()
	found := map[string]*finding{}
	at := func(t string) *finding {
		if found[t] == nil {
			found[t] = &finding{state: "unknown"}
		}
		return found[t]
	}
	type score struct{ good, bad, high, accepted, unknown int }
	scores := map[string]*score{}
	devs := []*Device{}
	for _, d := range h.devs {
		if d.Kind != "demo" {
			devs = append(devs, d)
		}
	}
	sort.Slice(devs, func(i, j int) bool { return strings.ToLower(devs[i].Name) < strings.ToLower(devs[j].Name) })
	looked, programs := 0, 0
	for _, d := range devs {
		r := h.facts[d.ID]
		if r == nil {
			continue
		}
		looked++
		programs += len(r.Facts.Software)
		for _, x := range r.Facts.results() {
			if x.Strict && !strict {
				continue
			}
			c := scores[x.Topic]
			if c == nil {
				c = &score{}
				scores[x.Topic] = c
			}
			switch x.Result {
			case good:
				c.good++
			case unknown:
				c.unknown++
			case bad:
				if a := h.accepted(d.ID, x.ID); a != nil {
					c.accepted++
					at(x.Topic).gaps = append(at(x.Topic).gaps, gap{d.Name, x.Name + " (risk accepted by " + a.Who + ": " + a.Why + ")", "", 0})
					continue
				}
				c.bad++
				if x.Sev >= sevHigh {
					c.high++
				}
				at(x.Topic).gaps = append(at(x.Topic).gaps, gap{d.Name, x.Name, x.Fix, x.Sev})
			}
		}
	}
	for t, c := range scores {
		f := at(t)
		switch {
		case c.high > 0:
			f.state = "open"
		case c.bad > 0 || c.accepted > 0:
			f.state = "partly"
		case c.good > 0:
			f.state = "met"
		}
		line := fmt.Sprintf("%d of %s about %s in order, on %s", c.good, many(c.good+c.bad+c.accepted, "check", "checks"), topicNames[t], many(looked, "device", "devices"))
		if c.unknown > 0 {
			line += fmt.Sprintf("; %d could not be read", c.unknown)
		}
		f.seen = append(f.seen, line)
	}

	// Updates: the known weaknesses count as well.
	p := at("patch")
	if ds, ok := weakness["devices"].([]weakDevice); ok {
		names := map[string]string{}
		for _, d := range devs {
			names[d.ID] = d.Name
		}
		n, compared := 0, 0
		for _, d := range ds {
			compared += d.Checked
			for _, r := range d.Rows {
				if r.Accept != "" || names[d.Dev] == "" {
					continue
				}
				n++
				sev := sevMedium
				if r.Used > 0 || r.Worst >= 9 {
					sev, p.state = sevHigh, "open"
				} else if p.state == "met" || p.state == "unknown" {
					p.state = "partly"
				}
				fix := "Install the newest version."
				if r.Fix != "" {
					fix = "Update to " + r.Fix + " or newer."
				}
				p.gaps = append(p.gaps, gap{names[d.Dev], fmt.Sprintf("%s has %s", r.Name, many(r.Total, "known weakness", "known weaknesses")), fix, sev})
			}
		}
		if compared > 0 {
			if p.state == "unknown" {
				p.state = "met"
			}
			p.seen = append(p.seen, fmt.Sprintf("%s compared with the national vulnerability database, %d need an update", many(compared, "program", "programs"), n))
		}
	}

	inv := at("inventory")
	inv.state = map[bool]string{true: "met", false: "partly"}[looked == len(devs) && looked > 0]
	inv.seen = append(inv.seen, fmt.Sprintf("%s known, %d looked at from the inside, %s listed", many(len(devs), "device", "devices"), looked, many(programs, "installed program", "installed programs")))
	for _, d := range devs {
		if h.facts[d.ID] == nil {
			inv.gaps = append(inv.gaps, gap{d.Name, "Only its logs are known, not its software and settings", "Install the agent if it is a computer.", sevLow})
		}
	}

	lg := at("logging")
	lg.seen = append(lg.seen, fmt.Sprintf("Logs are kept for %s", many(h.set.Days, "day", "days")))
	if h.set.Days < 90 {
		lg.gaps = append(lg.gaps, gap{"Elucetic Watch", fmt.Sprintf("Logs are only kept for %s", many(h.set.Days, "day", "days")), "Keep them longer under Log collection. PCI DSS asks for a year, of which three months at hand.", sevMedium})
		if lg.state == "met" || lg.state == "unknown" {
			lg.state = "partly"
		}
	}

	mon, quiet := at("monitoring"), 0
	for _, d := range devs {
		if st := d.status(now); st != "online" {
			quiet++
			mon.gaps = append(mon.gaps, gap{d.Name, "It isn't sending its logs now", "Check whether it is switched off, or its agent has stopped.", sevMedium})
		}
	}
	on := len(rules) + len(h.sigmaSet().Rules) + len(h.set.Custom)
	for id := range h.set.RulesOff {
		if ruleByID(id) != nil {
			on--
		}
	}
	mon.state = "met"
	if quiet > 0 {
		mon.state = "partly"
	}
	mon.seen = append(mon.seen, fmt.Sprintf("%s on %s, %s sending logs now", many(on, "detection rule", "detection rules"), many(len(devs), "device", "devices"), many(len(devs)-quiet, "device is", "devices are")))
	if h.set.Sigma.Off {
		mon.state = "partly"
		mon.gaps = append(mon.gaps, gap{"Elucetic Watch", "The Sigma rules are switched off", "Switch them on under Detection rules.", sevMedium})
	}

	files := at("files")
	files.state = "met"
	files.seen = append(files.seen, "What starts by itself and important system files are compared every minute")
	if len(h.set.Folders) > 0 {
		files.seen = append(files.seen, many(len(h.set.Folders), "chosen folder is", "chosen folders are")+" watched on this PC")
	} else {
		files.state = "partly"
		files.gaps = append(files.gaps, gap{"This PC", "No folders of your own are watched", "Choose them under Log collection, Folders to watch.", sevLow})
	}

	inc, bySev := at("incident"), [5]int{}
	closed, took, waiting := 0, time.Duration(0), 0
	for _, a := range h.alerts {
		if a.Dev == demoID || a.Last.Before(from) {
			continue
		}
		bySev[min(max(a.Sev, 0), 4)]++
		if a.Sev < sevHigh {
			continue
		}
		if a.Status == "closed" {
			closed++
			took += a.Closed.Sub(a.First)
		} else if now.Sub(a.First) > 72*time.Hour {
			waiting++
			inc.gaps = append(inc.gaps, gap{h.nameOf(a.Dev), "Open for more than three days: " + a.Title, "Look at it and close it, or open an incident.", a.Sev})
		}
	}
	inc.state = map[bool]string{true: "met", false: "partly"}[waiting == 0]
	inc.seen = append(inc.seen, fmt.Sprintf("In the last %s: %d critical, %d high, %d medium and %d low alerts", many(days, "day", "days"), bySev[4], bySev[3], bySev[2], bySev[1]))
	if closed > 0 {
		inc.seen = append(inc.seen, fmt.Sprintf("%s closed, on average %s after they started", many(closed, "high or critical alert was", "high or critical alerts were"), longish(took/time.Duration(closed))))
	}

	order := map[string]int{"open": 3, "partly": 2, "unknown": 1, "met": 0}
	out := []reportRow{}
	count := map[string]int{}
	for _, c := range s.Controls {
		r := reportRow{Ref: c.Ref, Name: c.Name, State: "met", Seen: []string{}, Gaps: []gap{}}
		for _, t := range c.Topics {
			f := at(t)
			if order[f.state] > order[r.State] {
				r.State = f.state
			}
			r.Seen = append(r.Seen, f.seen...)
			r.Gaps = append(r.Gaps, f.gaps...)
		}
		if len(r.Seen) == 0 {
			r.State, r.Seen = "unknown", []string{"Nothing was read about this yet"}
		}
		sort.SliceStable(r.Gaps, func(i, j int) bool { return r.Gaps[i].Sev > r.Gaps[j].Sev })
		count[r.State]++
		out = append(out, r)
	}
	return map[string]any{"id": s.ID, "name": s.Name, "at": now, "from": from, "days": days, "strict": strict, "rows": out, "count": count, "other": s.Other, "devices": len(devs), "looked": looked, "version": version}, nil
}

func (h *Hub) nameOf(id string) string {
	if d := h.devs[id]; d != nil {
		return d.Name
	}
	return "Removed device"
}

func longish(d time.Duration) string {
	switch {
	case d < time.Hour:
		return many(max(1, int(d.Minutes())), "minute", "minutes")
	case d < 48*time.Hour:
		return many(int(d.Hours()+.5), "hour", "hours")
	}
	return many(int(d.Hours()/24+.5), "day", "days")
}

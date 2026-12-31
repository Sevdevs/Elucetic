package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"elucetic-watch/files"
	"elucetic-watch/threat"
	"elucetic-watch/win"
)

func withThreats(t *testing.T) *Hub {
	t.Helper()
	h := hub(t)
	x := func(id, text string) {
		k, wrong := threat.Typed(id, text)
		if len(wrong) > 0 {
			t.Fatal(wrong)
		}
		h.threats.known[id] = k
	}
	x("networks", "203.0.112.0/22")
	x("attackers", "198.51.100.7")
	x("sites", "evil.example")
	x("files", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
	h.set.Threats = ThreatSet{Use: map[string]bool{"files": true}, Own: "192.168.1.77", Never: "203.0.113.200"}
	h.useThreats()
	return h
}

func threatAlerts(h *Hub) (out []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.alerts {
		if strings.HasPrefix(a.Rule, "threat-") {
			out = append(out, fmt.Sprintf("%s %d %s", a.Rule, a.Sev, a.Title))
		}
	}
	return
}

func TestThreatsInLogs(t *testing.T) {
	sysmon := func(raw map[string]string) Event {
		return Event{T: time.Now(), Src: "Sysmon", Kind: kOther, Msg: "x", raw: raw, channel: "Microsoft-Windows-Sysmon/Operational", extra: true, F: map[string]string{"event": "3"}}
	}
	ev := func(kind, src, addr, msg string, f map[string]string) Event {
		return Event{T: time.Now(), Src: src, Kind: kind, IP: addr, User: "ann", Msg: msg, F: f}
	}
	for _, c := range []struct {
		name string
		e    Event
		want string
	}{
		{"login", ev(kLoginOK, "sshd", "198.51.100.7", "Accepted password", nil), "threat-in 4 ann logged in from 198.51.100.7, a known attacker"},
		{"login from elsewhere", ev(kLoginOK, "sshd", "198.51.100.8", "Accepted password", nil), ""},
		{"only knocking", ev(kLoginFail, "sshd", "198.51.100.7", "Failed password", map[string]string{}), ""},
		{"stopped by the firewall", ev(kBlock, "kernel", "203.0.113.5", "block", map[string]string{"dst": "192.168.1.2"}), ""},
		{"stopped on its way out", ev(kBlock, "kernel", "192.168.1.5", "block", map[string]string{"dst": "203.0.113.5"}), ""},
		{"out through the firewall", ev(kAllow, "kernel", "192.168.1.5", "allow", map[string]string{"dst": "203.0.113.5"}), "threat-out 3 Contact with 203.0.113.5: Networks run by criminals"},
		{"one that never counts", ev(kAllow, "kernel", "192.168.1.5", "allow", map[string]string{"dst": "203.0.113.200"}), ""},
		{"a name server", ev(kOther, "dnsmasq", "", "query[A] www.evil.example from 192.168.1.9", nil), "threat-out 2 Contact with www.evil.example: Bad sites"},
		{"another name server", ev(kOther, "named", "", "client @0x7f 192.168.1.9#5353 (cdn.evil.example): query: cdn.evil.example IN A + (192.168.1.1)", nil), "threat-out 2 Contact with cdn.evil.example: Bad sites"},
		{"a mail that names a bad site", ev(kOther, "postfix/smtpd", "", "reject from=<a@evil.example>", nil), ""},
		{"your own list", ev(kLoginFail, "sshd", "192.168.1.77", "Failed password", map[string]string{}), "threat-out 3 192.168.1.77 came here: your own list"},
		{"Sysmon: connection", sysmon(map[string]string{"DestinationIp": "203.0.113.5", "Initiated": "true", "Image": `C:\x.exe`}), "threat-out 3 Contact with 203.0.113.5: Networks run by criminals"},
		{"Sysmon: somebody comes in", sysmon(map[string]string{"DestinationIp": "203.0.113.5", "Initiated": "false"}), ""},
		{"Sysmon: name", sysmon(map[string]string{"QueryName": "a.evil.example"}), "threat-out 2 Contact with a.evil.example: Bad sites"},
		{"Sysmon: program", sysmon(map[string]string{"Hashes": "MD5=44D88612FEA8A8F36DE82E1278ABB02F,SHA256=275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F", "Image": `C:\Temp\x.exe`}), `threat-file 4 Known malware: C:\Temp\x.exe`},
	} {
		h := withThreats(t)
		h.Ingest(localID, []Event{c.e})
		if got := strings.Join(threatAlerts(h), "; "); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// What only knocks is no alert, but the line says it, and can be found.
	h := withThreats(t)
	h.Ingest(localID, []Event{ev(kLoginFail, "sshd", "198.51.100.7", "Failed password", nil)})
	if l := h.store.Search(Query{Text: "Addresses that attack", Limit: 5}); len(l) != 1 || l[0].F["threat"] != "198.51.100.7: Addresses that attack" {
		t.Error(l)
	}
}

// A file that is put in a watched folder is compared as well.
func TestThreatFile(t *testing.T) {
	h, d := withThreats(t), t.TempDir()
	h.threats.known["files"], _ = threat.Typed("files", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08") // of "test"
	h.useThreats()
	now := time.Now()
	m, _, _ := files.Look([]string{d}, files.Memory{}, now)
	_ = os.WriteFile(filepath.Join(d, "invoice.exe"), []byte("test"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "fine.txt"), []byte("test 2"), 0o600)
	_, cs, _ := files.Look([]string{d}, m, now.Add(5*time.Second))
	for _, c := range cs {
		h.Ingest(localID, []Event{parseAgent(folderLine(c, now), now)})
	}
	if l := threatAlerts(h); len(l) != 1 || !strings.HasSuffix(l[0], "invoice.exe") || !strings.HasPrefix(l[0], "threat-file 4") {
		t.Error(l)
	}
}

func TestThreatConnections(t *testing.T) {
	h, told, now := withThreats(t), toldList{}, time.Now()
	s := h.threats.set.Load()
	l := []win.Conn{{To: "93.184.216.34", Port: 443, Prog: "chrome.exe"}, {To: "203.0.113.5", Port: 443, Prog: "x.exe"}, {To: "203.0.113.5", Port: 443, Closed: true}, {To: "198.51.100.7", Port: 3389, Prog: "svchost.exe", In: true}}
	evs := connEvents(s, l, told, now)
	if len(evs) != 2 || evs[0].Msg != "x.exe was connected to 203.0.113.5, port 443" || evs[1].F["way"] != "in" {
		t.Fatalf("%+v", evs)
	}
	h.Ingest(localID, evs)
	if a := threatAlerts(h); len(a) != 1 || a[0] != "threat-out 3 Contact with 203.0.113.5: Networks run by criminals" {
		t.Error(a)
	}
	if evs = connEvents(s, l, told, now.Add(10*time.Second)); len(evs) != 0 {
		t.Error("told again", evs)
	}
	if evs = connEvents(s, l, told, now.Add(61*time.Minute)); len(evs) != 2 {
		t.Error("not told after an hour", evs)
	}
	if evs = connEvents(s, l[2:3], toldList{}, now); len(evs) != 1 || !strings.HasPrefix(evs[0].Msg, "A program that has ended") {
		t.Error(evs)
	}
}

// Fetching: the new list is used at once, and nonsense never takes the place of a good one.
func TestFetchThreats(t *testing.T) {
	page, hits := "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			w.WriteHeader(404)
			return
		}
		if hits++; page == "" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, page)
	}))
	defer srv.Close()
	was := threat.Lists
	defer func() { threat.Lists = was }()
	x := &threat.List{ID: "attackers", Name: "Addresses that attack", Of: "addresses", Least: 3, URLs: [][]string{{srv.URL + "/gone", srv.URL}}}
	threat.Lists = []*threat.List{x, {ID: "files", Of: "files", Ask: true, URLs: [][]string{{srv.URL + "/gone", srv.URL}}}}
	h := hub(t)
	good := "1.2.3.4\n1.2.3.5\n1.2.3.6\n1.2.3.7\n1.2.3.8\n1.2.3.9\n1.2.3.10\n1.2.3.11\n1.2.3.12\n1.2.3.13\n"
	page = good
	h.fetchThreats(false)
	if on := h.threats.set.Load().Addr("1.2.3.4"); len(on) != 1 || hits != 1 {
		t.Fatal(on, hits)
	}
	for _, page = range []string{"", "<html>no</html>", "1.2.3.4\n1.2.3.5\n1.2.3.6\n"} {
		h.threats.tried = map[string]time.Time{}
		h.fetchThreats(true)
		if on := h.threats.set.Load().Addr("1.2.3.12"); len(on) != 1 || h.threats.errs["attackers"] == "" {
			t.Errorf("after %q: %v, %q", page, on, h.threats.errs["attackers"])
		}
	}
	n := hits
	if h.fetchThreats(true); hits != n {
		t.Error("asked again within the hour")
	}
	// After a restart it is there without asking.
	h2 := &Hub{dir: h.dir}
	h2.threats.known, h2.threats.at = map[string]*threat.Known{}, map[string]time.Time{}
	h2.loadThreats()
	if on := h2.threats.set.Load().Addr("1.2.3.12"); len(on) != 1 || time.Since(h2.threats.at["attackers"]) > time.Minute {
		t.Error("forgotten", on)
	}
	l, _ := filepath.Glob(filepath.Join(h.dir, "threats", ".new-*"))
	if len(l) > 0 {
		t.Error("left behind", l)
	}
}

func TestSetThreats(t *testing.T) {
	h := withThreats(t)
	if err := h.SetThreats(map[string]string{"own": "bad.example\nwhat is this!", "never": ""}); err == nil {
		t.Error("nonsense was taken")
	}
	if err := h.SetThreats(map[string]string{"own": "bad.example # seen in case 7", "never": "evil.example"}); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{"https://x.bad.example/a": "your own list", "evil.example": "", "203.0.113.5": "Networks run by criminals", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "Malware files"} {
		if r, err := h.AskThreats(q); err != nil || r["on"] != want {
			t.Error(q, r, err)
		}
	}
	if _, err := h.AskThreats("<script>"); err == nil {
		t.Error("asked for nonsense")
	}
	if err := h.SetThreats(map[string]string{"list": "networks", "on": "no"}); err != nil || len(h.threats.set.Load().Addr("203.0.113.5")) != 0 {
		t.Error("a list that is off is still used", err)
	}
	if err := h.SetThreats(map[string]string{"list": "nothing", "on": "yes"}); err == nil {
		t.Error("an unknown list was taken")
	}
}

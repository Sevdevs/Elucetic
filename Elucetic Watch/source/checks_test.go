package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"elucetic-watch/kql"
)

func result(f Facts, id string) string {
	for _, r := range f.results() {
		if r.ID == id {
			return r.Result
		}
	}
	return none
}

func TestChecks(t *testing.T) {
	for _, c := range []struct {
		id, os string
		v      map[string]string
		want   string
	}{
		// What could not be read is never called safe.
		{"win-uac", "windows", nil, unknown},
		{"win-uac", "windows", map[string]string{"uac": "1", "uac-ask": "5"}, good},
		{"win-uac", "windows", map[string]string{"uac": "1", "uac-ask": "0"}, bad},
		{"win-uac", "windows", map[string]string{"uac": "0", "uac-ask": "5"}, bad},
		{"win-uac", "windows", map[string]string{"uac": "1"}, unknown},
		{"win-smb1", "windows", map[string]string{"smb1": ""}, good}, // looked, not set: off on today's Windows
		{"win-smb1", "windows", map[string]string{"smb1": "1"}, bad},
		{"win-lsa", "windows", map[string]string{"lsa": ""}, unknown}, // Windows may have it on without writing it down
		{"win-lsa", "windows", map[string]string{"lsa": "2"}, good},
		{"win-lsa", "windows", map[string]string{"lsa": "0"}, bad},
		{"win-secureboot", "windows", map[string]string{"secureboot": ""}, unknown},
		{"win-rdp", "windows", map[string]string{"rdp": "off", "rdp-nla": "0"}, none},
		{"win-rdp", "windows", map[string]string{"rdp": "on", "rdp-nla": "0"}, bad},
		{"win-rdp", "windows", map[string]string{"rdp": "on", "rdp-nla": "1"}, good},
		{"win-rdp", "windows", map[string]string{"rdp": "on", "rdp-nla": ""}, unknown},
		{"win-firewall-public", "windows", map[string]string{"fw:Public": "1", "fw-policy:Public": "0"}, bad}, // the policy wins
		{"win-firewall-public", "windows", map[string]string{"fw:Public": "0", "fw-policy:Public": ""}, bad},
		{"win-firewall-public", "windows", map[string]string{"fw:Public": ""}, unknown},
		{"win-llmnr", "windows", map[string]string{"llmnr": ""}, bad},
		{"win-llmnr", "windows", map[string]string{"llmnr": "0"}, good},
		{"win-defender-drive", "windows", map[string]string{"defender-skips-drive": "yes"}, bad},
		{"win-defender-drive", "windows", nil, unknown},
		{"lin-ssh-root", "linux", map[string]string{"ssh": "no"}, none},
		{"lin-ssh-root", "linux", map[string]string{"ssh": "yes"}, unknown},
		{"lin-ssh-root", "linux", map[string]string{"ssh": "yes", "ssh:permitrootlogin": ""}, good},
		{"lin-ssh-root", "linux", map[string]string{"ssh": "yes", "ssh:permitrootlogin": "yes"}, bad},
		{"lin-ssh-password", "linux", map[string]string{"ssh": "yes", "ssh:passwordauthentication": ""}, bad}, // on unless turned off
		{"lin-shadow", "linux", map[string]string{"mode:/etc/shadow": "640"}, good},
		{"lin-shadow", "linux", map[string]string{"mode:/etc/shadow": "0"}, good},
		{"lin-shadow", "linux", map[string]string{"mode:/etc/shadow": "644"}, bad},
		{"lin-shadow", "linux", map[string]string{"mode:/etc/shadow": "rubbish"}, unknown},
		{"lin-crontab", "linux", map[string]string{"mode:/etc/crontab": ""}, none}, // not there
		{"lin-uid0", "linux", map[string]string{"uid0": "yes"}, bad},
		{"lin-uid0", "linux", map[string]string{"uid0": ""}, good},
		{"lin-aslr", "linux", map[string]string{"sysctl:kernel/randomize_va_space": "1"}, bad},
		{"lin-firewall", "linux", nil, unknown},
		{"lin-uac", "linux", nil, none},
	} {
		if got := result(Facts{OS: c.os, Values: c.v}, c.id); got != c.want {
			t.Errorf("%s with %v: %s, want %s", c.id, c.v, got, c.want)
		}
	}
	seen := map[string]bool{}
	for _, c := range checks {
		if seen[c.ID] || c.Name == "" || c.Why == "" || c.Fix == "" || c.Sev < sevLow || c.Sev > sevCritical || c.test == nil {
			t.Error("not complete or twice:", c.ID)
		}
		seen[c.ID] = true
	}
}

func facts(os string, v map[string]string, ports ...Port) Facts {
	return Facts{OS: os, Values: v, Ports: ports}
}

func TestFactsRaiseAlertsOnlyForNews(t *testing.T) {
	h := hub(t)
	now := time.Now()
	take := func(f Facts) {
		t.Helper()
		if now = now.Add(time.Hour); h.TakeFacts("x", f, now) != nil {
			t.Fatal("refused")
		}
	}
	safe := map[string]string{"uid0": "", "sysctl:kernel/randomize_va_space": "2"}
	web := Port{Addr: "0.0.0.0", Port: 80, Prog: "nginx"}
	take(facts("linux", safe, web, Port{Addr: "127.0.0.1", Port: 6379}))
	if n := len(open(h)); n != 0 {
		t.Fatalf("the first look is where things start, not news: %d alerts", n)
	}
	take(facts("linux", safe, web, Port{Addr: "::", Port: 6379, Prog: "redis"}, Port{Addr: "0.0.0.0", Port: 50123, Prog: "game"}, Port{Addr: "::1", Port: 9200}))
	a := open(h)["new-port"]
	if a == nil || a.Sev != sevHigh || !strings.Contains(a.Title, "Redis") || a.Count != 1 || len(h.alerts) != 1 {
		t.Fatalf("Redis open to the network: %+v", h.alerts)
	}
	_ = h.CloseAlert(a.ID, "expected", "", "")
	take(facts("linux", safe, web))
	take(facts("linux", safe, web, Port{Addr: "::", Port: 6379, Prog: "redis"}))
	if open(h)["new-port"] != nil {
		t.Error("a port that comes back is not new")
	}
	take(facts("linux", map[string]string{"uid0": "yes", "sysctl:kernel/randomize_va_space": "2"}, web))
	if a := open(h)["weaker"]; a == nil || a.Sev != sevHigh {
		t.Fatal("a second root account must raise an alert")
	}
	// Not being able to read a setting any more is not the same as it being wrong.
	h2 := hub(t)
	_ = h2.TakeFacts("x", facts("linux", safe), now)
	_ = h2.TakeFacts("x", facts("linux", nil), now.Add(time.Hour))
	if len(h2.alerts) != 0 {
		t.Error("unreadable is not unsafe")
	}
}

func TestSoftwareNews(t *testing.T) {
	var got []string
	old := []Software{{Name: "curl", Version: "1"}, {Name: "gone", Version: "3"}, {Name: "kernel", Version: "1"}}
	now := []Software{{Name: "curl", Version: "2"}, {Name: "kernel", Version: "1"}, {Name: "kernel", Version: "2"}, {Name: "new", Version: "9"}}
	softwareNews(old, now, func(_, m string, _ map[string]string) { got = append(got, m) })
	want := "curl was changed from 1 to 2|kernel 2 was installed|new 9 was installed|gone 3 was removed"
	if strings.Join(got, "|") != want {
		t.Errorf("got %v", got)
	}
}

func TestFactsAreNotTrusted(t *testing.T) {
	h := hub(t)
	if h.TakeFacts("x", Facts{OS: "<script>"}, time.Now()) == nil || h.TakeFacts("nobody", facts("linux", nil), time.Now()) == nil ||
		h.TakeFacts("x", Facts{OS: "linux", Software: make([]Software, 20001)}, time.Now()) == nil {
		t.Error("should be refused")
	}
	f := facts("linux", map[string]string{"a\x00b": strings.Repeat("x", 9999)}, Port{Addr: "not an address", Port: 5}, Port{Addr: "0.0.0.0", Port: 70000}, Port{Addr: "::ffff:127.0.0.1", Port: 8}, Port{Addr: "::ffff:127.0.0.1", Port: 8})
	f.Software = []Software{{Name: strings.Repeat("n", 5000)}}
	if err := h.TakeFacts("x", f, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := h.facts["x"].Facts
	if len(r.Ports) != 1 || r.Ports[0].open() || len(r.Software[0].Name) > 203 || r.Values["ab"] == "" || len(r.Values["ab"]) > 1503 {
		t.Errorf("not cleaned: %+v", r.Ports)
	}
}

func TestFactsSurviveARestartAndRemoval(t *testing.T) {
	h := hub(t)
	_ = h.TakeFacts("x", facts("linux", map[string]string{"uid0": "yes"}, Port{Addr: "0.0.0.0", Port: 22}), time.Now())
	if err := h.Accept("x", "lin-uid0", "a test machine", "Thandi"); err != nil {
		t.Fatal(err)
	}
	h.Save()
	b, err := OpenHub(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	c := b.Checks()
	if len(c) != 1 || len(c[0].Ports) != 1 || !c[0].Ports[0].Open {
		t.Fatalf("after a restart: %+v", c)
	}
	for _, r := range c[0].Results {
		if r.ID == "lin-uid0" && r.Accept != "Thandi: a test machine" {
			t.Errorf("accepted: %q", r.Accept)
		}
	}
	_ = os.WriteFile(b.factsFile("x"), []byte("{damaged"), 0o600)
	if d, err := OpenHub(h.dir); err != nil || len(d.Checks()) != 0 {
		t.Error("a damaged file may not stop Watch")
	}
	if err := b.Remove("x"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.factsFile("x")); err == nil || len(b.Checks()) != 0 || len(b.set.Accepted) != 0 {
		t.Error("removing a device must remove what was known about it")
	}
}

func TestFactsInKQL(t *testing.T) {
	h := hub(t)
	f := facts("linux", map[string]string{"uid0": "yes"}, Port{Addr: "0.0.0.0", Port: 22}, Port{Addr: "127.0.0.1", Port: 5432})
	f.Software = []Software{{Name: "openssl", Version: "3.0.2"}, {Name: "curl", Version: "8"}}
	_ = h.TakeFacts("x", f, time.Now().Add(-time.Minute))
	_ = h.Accept("x", "lin-uid0", "ok", "me")
	for q, want := range map[string]string{
		`DeviceTvmSoftwareInventory | where SoftwareName has "openssl" | project DeviceName, SoftwareVersion`:                            `[["x","3.0.2"]]`,
		`DeviceTvmSecureConfigurationAssessment | where IsCompliant == false | project ConfigurationId, ConfigurationImpact, IsAccepted`: `[["lin-uid0",3,true]]`,
		`DeviceTvmSecureConfigurationAssessment | where ConfigurationId == "lin-firewall" | project IsCompliant`:                         `[[null]]`,
		`DeviceOpenPorts | where IsExposed | project LocalPort`:                                                                          `[[22]]`,
		`DeviceTvmSoftwareInventory | take 1 | count`:                                                                                    `[[1]]`,
	} {
		res, err := kql.Run(t.Context(), q, h.tables(), kql.Options{Now: time.Now(), From: time.Now().Add(-time.Hour), MaxRows: 100, Limit: 10 * time.Second})
		if err != nil {
			t.Fatal(q, err)
		}
		if b, _ := json.Marshal(res.Rows); string(b) != want {
			t.Errorf("%s: %s, want %s", q, b, want)
		}
	}
}

func TestChecksAPI(t *testing.T) {
	h := hub(t)
	home := t.TempDir()
	a := &App{h: h, n: &Net{h: h}, token: "tok", home: home}
	_ = h.TakeFacts("x", facts("linux", map[string]string{"uid0": "yes"}), time.Now())
	ask := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, "http://127.0.0.1:8795"+path, strings.NewReader(body))
		r.Header.Set("X-Token", "tok")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.Server().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	accept := `{"dev":"x","check":"lin-uid0","why":"known"}`
	_ = os.WriteFile(filepath.Join(home, "people.json"), []byte(`{"current":"b","people":[{"id":"b","name":"Bea","role":"junior"}]}`), 0o600)
	if c, b := ask("POST", "/api/check/accept", accept); c != http.StatusUnprocessableEntity || !strings.Contains(b, "junior analyst can't") {
		t.Errorf("a junior may not accept a risk: %d %s", c, b)
	}
	_ = os.WriteFile(filepath.Join(home, "people.json"), []byte(`{"current":"b","people":[{"id":"b","name":"Bea","role":"senior"}]}`), 0o600)
	if c, b := ask("POST", "/api/check/accept", accept); c != 200 {
		t.Errorf("%d %s", c, b)
	}
	if c, b := ask("GET", "/api/checks", ""); c != 200 || !strings.Contains(b, `"accept":"Bea: known"`) {
		t.Errorf("%d %s", c, b)
	}
	if c, _ := ask("GET", "/api/software?dev=nobody", ""); c != 422 {
		t.Errorf("no such device: %d", c)
	}
}

func TestAPortThatGetsAName(t *testing.T) {
	h := hub(t)
	now := time.Now()
	f := func(prog string) Facts {
		return Facts{OS: "windows", Ports: []Port{{Addr: "0.0.0.0", Port: 135, Prog: prog}, {Addr: "::", Port: 135, Prog: prog}}}
	}
	for _, p := range []string{"", "svchost.exe", "svchost.exe"} {
		if err := h.TakeFacts(localID, f(p), now); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(h.store.Search(Query{})); n != 0 {
		t.Fatal("a name for a known port is no news", n)
	}
	_ = h.TakeFacts(localID, f("evil.exe"), now)
	if n := len(h.store.Search(Query{})); n != 1 {
		t.Error("another program on that port is", n)
	}
}

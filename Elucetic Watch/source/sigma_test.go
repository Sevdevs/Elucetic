package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"elucetic-watch/sigma"
	"elucetic-watch/win"
)

func sysmon(id int, f ...string) string {
	var b strings.Builder
	for i := 0; i < len(f); i += 2 {
		fmt.Fprintf(&b, `<Data Name="%s">%s</Data>`, f[i], f[i+1])
	}
	return winEvent("Microsoft-Windows-Sysmon/Operational", id, "<EventData>"+b.String()+"</EventData>")
}

func feed(t *testing.T, h *Hub, dev string, raws ...string) {
	t.Helper()
	var es []Event
	for _, r := range raws {
		e, _, ok := parseWindows(r)
		if !ok {
			t.Fatal("not read: " + r)
		}
		es = append(es, e)
	}
	h.Ingest(dev, es)
}

func openOf(h *Hub, prefix string) (out []*Alert) {
	for _, a := range h.alerts {
		if a.Status == "open" && strings.HasPrefix(a.Rule, prefix) {
			out = append(out, a)
		}
	}
	return
}

func testHub(t *testing.T) *Hub {
	h, err := OpenHub(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestThePackIsWhole(t *testing.T) {
	h := testHub(t)
	n := len(h.sigmaSet().Rules)
	if len(h.sigma.rules) < 2500 || n < 1500 || h.sigma.release == "" {
		t.Fatal(len(h.sigma.rules), n, h.sigma.release)
	}
	for id := range noisy {
		if r := h.sigma.rules[id]; r == nil || h.sigmaOn(r) {
			t.Error(id, "should be there, and off")
		}
	}
	for _, r := range h.sigma.rules {
		if x := h.rule(sigmaID + r.ID); x == nil || x.Name == "" || x.Sev < sevMedium || x.What == "" {
			t.Errorf("%s: %+v", r.ID, x)
		}
	}
}

// A rule about an event that Watch never asks Windows for would never fire.
func TestEveryRuleGetsItsEvents(t *testing.T) {
	h := testHub(t)
	h.loadSigma()
	asked := map[string]map[string]bool{}
	reEv := regexp.MustCompile(`EventID=(\d+)`)
	for _, c := range win.Channels {
		if asked[c.Name] == nil {
			asked[c.Name] = map[string]bool{}
		}
		if c.Pick == "(EventID>=0)" {
			asked[c.Name]["*"] = true
		}
		ids := reEv.FindAllStringSubmatch(c.Pick, -1)
		if len(ids) > 18 {
			t.Error(c.Key, "asks for too much at once")
		}
		for _, m := range ids {
			asked[c.Name][m[1]] = true
		}
	}
	missing := map[string][]string{}
	for _, r := range h.sigma.rules {
		log, ok := strings.CutPrefix(r.Log, "win:")
		if !ok {
			continue
		}
		if asked[log] == nil {
			missing[log] = append(missing[log], r.Title)
		}
		for _, id := range r.IDs {
			if !asked[log]["*"] && !asked[log][id] {
				missing[log] = append(missing[log], id+" "+r.Title)
			}
		}
	}
	for l, m := range missing {
		sort.Strings(m)
		t.Error(l, m)
	}
}

func TestSigmaAlerts(t *testing.T) {
	h := testHub(t)
	bad := sysmon(1, "Image", `C:\Windows\System32\vssadmin.exe`, "OriginalFileName", "VSSADMIN.EXE", "CommandLine", "vssadmin delete shadows /all /quiet", "ParentImage", `C:\Users\a\x.exe`, "User", `PC\ann`)
	feed(t, h, localID, bad, bad)
	all := h.alerts
	if len(all) != 1 || all[0].Count != 2 {
		t.Fatalf("one alert for the same thing, not %d: %+v", len(all), all)
	}
	// Something only Sigma knows, in an event that is otherwise not kept.
	before := len(h.store.Search(Query{Limit: 100}))
	quiet := sysmon(11, "Image", `C:\Windows\explorer.exe`, "TargetFilename", `C:\Users\a\notes.txt`)
	dump := sysmon(11, "Image", `C:\Users\a\x.exe`, "TargetFilename", `C:\Users\a\lsass.dmp`)
	feed(t, h, localID, quiet, dump, quiet)
	l := openOf(h, sigmaID)
	if len(l) == 0 {
		t.Fatal("the memory copy of lsass wasn't noticed")
	}
	a := l[len(l)-1]
	if a.Sev < sevHigh || a.Events[0].F["sigma_by"] == "" || a.Events[0].F["TargetFilename"] == "" || a.Events[0].ID == 0 {
		t.Errorf("%+v", a)
	}
	if got := len(h.store.Search(Query{Limit: 100})); got != before+1 {
		t.Errorf("kept %d lines, not 1", got-before)
	}
	// Muted, switched off, switched on again.
	if err := h.CloseAlert(a.ID, "expected", "", "same"); err != nil {
		t.Fatal(err)
	}
	n := len(h.alerts)
	feed(t, h, localID, dump)
	for _, x := range h.alerts[n:] {
		if x.Rule == a.Rule {
			t.Error("muted, but it came again")
		}
	}
	_ = h.SwitchSigma("all", false)
	n = len(h.alerts)
	feed(t, h, localID, sysmon(11, "Image", `C:\b.exe`, "TargetFilename", `C:\b\lsass.dmp`))
	if len(h.alerts) != n {
		t.Error("switched off, but it fired")
	}
	if h.SwitchSigma(a.Rule, true) == nil {
		t.Error("one can't go on while all are off")
	}
	if h.SwitchSigma("sigma-nothing", true) == nil {
		t.Error("an unknown rule")
	}
}

func TestManyDifferentThingsAreOneAlert(t *testing.T) {
	h := testHub(t)
	for i := range 60 {
		feed(t, h, localID, sysmon(11, "Image", fmt.Sprintf(`C:\p%c%c.exe`, 'a'+i%26, 'a'+i/26), "TargetFilename", `C:\Users\a\lsass.dmp`))
	}
	by := map[string]int{}
	for _, a := range openOf(h, sigmaID) {
		by[a.Rule]++
	}
	for r, n := range by {
		if n > mostSigma+1 {
			t.Error(r, n)
		}
	}
	if len(by) == 0 {
		t.Error("nothing found")
	}
}

const ownRule = `title: Our secret file was opened
id: 11111111-2222-3333-4444-555555555555
level: critical
logsource:
    product: windows
    category: file_event
detection:
    s:
        TargetFilename|endswith: '\plans.docx'
    condition: s
`

func TestOwnSigmaRules(t *testing.T) {
	h := testHub(t)
	ev := sysmon(11, "Image", `C:\x.exe`, "TargetFilename", `C:\plans.docx`)
	if l, err := h.AddSigma(ownRule, "Ann"); err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	if _, err := h.AddSigma(ownRule, "Ann"); err == nil {
		t.Error("twice the same")
	}
	for _, bad := range []string{"", "hello", "title: x", strings.Replace(ownRule, "condition: s", "condition: t", 1), strings.Replace(ownRule, "file_event", "nothing", 1), "a: &x b"} {
		if _, err := h.AddSigma(bad, "Ann"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	feed(t, h, localID, ev)
	const id = "sigma-11111111-2222-3333-4444-555555555555"
	if len(openOf(h, id)) != 1 {
		t.Fatal("the rule didn't fire")
	}
	h.Save()
	h2, err := OpenHub(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	if r := h2.rule(id); r == nil || !r.Own || !h2.sigmaOn(h2.sigma.rules[id[6:]]) {
		t.Fatal("gone after a restart")
	}
	if err := h2.SwitchSigma(id, false); err != nil || h2.sigmaOn(h2.sigma.rules[id[6:]]) {
		t.Error("can't be switched off", err)
	}
	if err := h2.DropSigma(id); err != nil || h2.rule(id) != nil || len(h2.set.Sigma.Own) != 0 {
		t.Error("can't be removed", err)
	}
	for r := range h2.sigma.rules {
		if h2.DropSigma(r) == nil {
			t.Error("a rule that comes with Watch was removed")
		}
		break
	}
	if len(openOf(h2, id)) != 1 {
		t.Error("the alert should stay")
	}
}

func TestSwitchingSigma(t *testing.T) {
	h := testHub(t)
	n := len(h.sigmaSet().Rules)
	_ = h.SwitchSigma("medium", true)
	m := len(h.sigmaSet().Rules)
	_ = h.SwitchSigma("medium", false)
	if m <= n || len(h.sigmaSet().Rules) != n {
		t.Error(n, m)
	}
	var med *sigma.Rule
	for _, r := range h.sigma.rules {
		if r.Level == sigma.Medium {
			med = r
		}
	}
	for _, id := range []string{med.ID, "3a9b8c1e-5b2e-4f7a-9d1c-2a7f3b6e1c55", h.sigmaSet().Rules[0].ID} {
		for _, on := range []bool{true, false, true} {
			if err := h.SwitchSigma(sigmaID+id, on); err != nil || h.sigmaOn(h.sigma.rules[id]) != on || slices.Contains(h.sigmaSet().Rules, h.sigma.rules[id]) != on {
				t.Error(id, on, err)
			}
		}
	}
	h.sigmaList()
}

func TestSigmaOnOtherDevices(t *testing.T) {
	h := testHub(t)
	h.devs["l"], h.devs["c"] = &Device{ID: "l", Name: "server", Kind: "agent"}, &Device{ID: "c", Name: "switch", Kind: "syslog"}
	h.Ingest("l", []Event{parseAgent(AgentLine{T: time.Now(), Prog: "bash", Msg: "() { :;}; /bin/bash -c id"}, time.Now()), parseAgent(AgentLine{T: time.Now(), Prog: "cron", Msg: "all is well"}, time.Now())})
	h.Ingest("c", []Event{parseSyslog("<189>1: Dec 30 10:00:00: %SYS-5-CONFIG_I: Configured from console by vty0", time.Now())})
	if h.devs["l"].Logs[sigma.Linux].IsZero() || h.devs["c"].Logs[sigma.Cisco].IsZero() {
		t.Error("not checked", h.devs["l"].Logs, h.devs["c"].Logs)
	}
}

// The whole way, with real events: SIGMA_ATTACKS and SIGMA_EVENTS as in package sigma.
func TestSigmaWithRealEvents(t *testing.T) {
	for _, v := range []string{"SIGMA_ATTACKS", "SIGMA_EVENTS"} {
		dir := os.Getenv(v)
		if dir == "" {
			continue
		}
		fs, _ := filepath.Glob(dir + "/*.jsonl")
		found, n := 0, 0
		var h *Hub
		for i, f := range fs {
			if i == 0 || v == "SIGMA_ATTACKS" {
				h = testHub(t)
				h.set.Sigma.Medium = os.Getenv("MEDIUM") != ""
			}
			o, _ := os.Open(f)
			s := bufio.NewScanner(o)
			s.Buffer(nil, 16<<20)
			for s.Scan() {
				var raw string
				_ = json.Unmarshal(s.Bytes(), &raw)
				if e, _, ok := parseWindows(raw); ok {
					n++
					h.Ingest(localID, []Event{e})
				}
			}
			_ = o.Close()
			if v == "SIGMA_ATTACKS" {
				if len(h.alerts) > 0 {
					found++
				} else if os.Getenv("ALL") != "" {
					t.Log("nothing:", filepath.Base(f))
				}
			}
		}
		if v == "SIGMA_ATTACKS" {
			t.Logf("%d of %d attack recordings raised an alert", found, len(fs))
			continue
		}
		t.Logf("%d events, %d kept, %d alerts", n, h.devs[localID].Count, len(h.alerts))
		by := map[string]int{}
		for _, a := range h.alerts {
			by[fmt.Sprintf("%d %-60.60s", a.Sev, h.rule(a.Rule).Name)]++
		}
		for k, c := range by {
			t.Log(c, k)
		}
	}
}

func TestRecordScript(t *testing.T) {
	for _, on := range []bool{true, false} {
		if s := recordScript(on); strings.Contains(s, `"`) || !strings.HasSuffix(s, "exit 3 }") { // it is passed on in single quotes
			t.Error(s)
		}
	}
	if f := os.Getenv("RECORD_SCRIPT"); f != "" {
		_ = os.WriteFile(f, []byte(recordScript(true)), 0o600)
		_ = os.WriteFile(f+".off", []byte(recordScript(false)), 0o600)
	}
}

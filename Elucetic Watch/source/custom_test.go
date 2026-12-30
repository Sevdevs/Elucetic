package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ask(t *testing.T, h *Hub, q string) string {
	t.Helper()
	r, err := h.query(context.Background(), q, time.Time{}, 1000)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	b, _ := json.Marshal(r.Rows)
	return string(b)
}

func TestTablesReadThePracticeAttack(t *testing.T) {
	h := hub(t)
	h.Demo()
	for q, want := range map[string]string{
		`SigninLogs | where ResultType == "50126" | summarize count() by IPAddress`:                        `[["203.0.113.77",11]]`,
		`SigninLogs | where ResultType == "0" | project UserPrincipalName | sort by UserPrincipalName asc`: `[["backup"],["thandi"]]`,
		`CommonSecurityLog | where DeviceAction == "Deny" | summarize dcount(DestinationPort)`:             `[[24]]`,
		`DeviceProcessEvents | where AccountName == "backup" | project FileName, ProcessCommandLine`:       `[["cat","/usr/bin/cat /etc/shadow"]]`,
		`SecurityAlert | where AlertSeverity == "Critical" | summarize n = count() | project n > 0`:        `[[true]]`,
		`Syslog | where ProcessName == "useradd" | project Computer`:                                       `[["Demo server"]]`,
		`SecurityEvent | count`: `[[0]]`,
		`Heartbeat | where Computer == "Demo server" | project CpuPercent`: `[[23]]`,
	} {
		if got := ask(t, h, q); got != want {
			t.Errorf("%s\n  got  %s\n  want %s", q, got, want)
		}
	}
	for _, tb := range h.tables() {
		ask(t, h, tb.Name+" | take 3")
	}
}

func TestTablesReadWindowsAndOldDays(t *testing.T) {
	h := hub(t)
	now := time.Now()
	e, _, _ := parseWindows(winEvent("Security", 4625, `<EventData><Data Name="TargetUserName">Heinz</Data><Data Name="IpAddress">10.0.0.4</Data><Data Name="LogonType">3</Data></EventData>`))
	e.T = now
	h.Ingest("x", []Event{e})
	if got := ask(t, h, `SecurityEvent | where EventID == 4625 | project Computer, Account, IpAddress, LogonType`); got != `[["x","Heinz","10.0.0.4",3]]` {
		t.Error(got)
	}
	// Push it out of memory: it has to come from the file.
	h.store.mu.Lock()
	_ = h.store.w.Flush()
	h.store.ring, h.store.all = []Event{{ID: h.store.next, T: now, Dev: "x", Src: "z"}}, false
	h.store.mu.Unlock()
	if got := ask(t, h, `SecurityEvent | count`); got != `[[1]]` {
		t.Error("from the file:", got)
	}
}

func TestOwnRules(t *testing.T) {
	h := hub(t)
	now := time.Now()
	fail := func(at time.Time, user string) Event {
		return Event{T: at, Src: "sshd", Kind: kLoginFail, User: user, IP: "203.0.113.5", Msg: "Failed password for " + user}
	}
	id, err := h.SaveCustom(Custom{Name: "Guessing at admin", Query: `SigninLogs | where ResultType != "0" | summarize Tries = count() by Computer, UserPrincipalName | where Tries >= 2`, Sev: 3, Every: 5, Back: 60, Each: true, On: true})
	if err != nil {
		t.Fatal(err)
	}
	mine := func() (n int, a *Alert) {
		for _, x := range h.alerts {
			if x.Rule == id && x.Status == "open" {
				n++
				a = x
			}
		}
		return
	}
	run := func(at time.Time) {
		h.mu.Lock()
		c := h.set.Custom[0]
		h.mu.Unlock()
		if _, err := h.runOne(c, at); err != nil {
			t.Fatal(err)
		}
	}
	h.Ingest("x", []Event{fail(now.Add(-3*time.Minute), "admin"), fail(now.Add(-2*time.Minute), "admin"), fail(now.Add(-2*time.Minute), "bob")})
	run(time.Now())
	n, a := mine()
	if n != 1 || a.Dev != "x" || a.Sev != 3 || a.Title != "Guessing at admin: admin" || a.Count != 1 || len(a.Found.Rows) != 1 {
		t.Fatalf("%d %+v", n, a)
	}
	run(time.Now()) // the same rows again: nothing new
	if a.Count != 1 {
		t.Error("the same rows were counted again")
	}
	_ = h.CloseAlert(a.ID, "expected", "", "")
	run(time.Now())
	if n, _ := mine(); n != 0 {
		t.Error("came back for what was already closed")
	}
	time.Sleep(5 * time.Millisecond)
	h.Ingest("x", []Event{fail(time.Now(), "admin"), fail(time.Now(), "admin")})
	run(time.Now())
	if n, _ := mine(); n != 1 {
		t.Error("something new after closing gave no alert")
	}
	// It survives a restart, and Watch still knows its name.
	h.Save()
	g, err := OpenHub(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	if r := g.rule(id); r == nil || r.Name != "Guessing at admin" || len(g.set.Custom) != 1 {
		t.Error("the rule was lost")
	}
	if _, err := h.SaveCustom(Custom{Name: "x", Query: `Syslogs | count`, Sev: 1, Every: 5, Back: 5}); err == nil || !strings.Contains(err.Error(), "Did you mean Syslog?") {
		t.Error("a wrong search was kept:", err)
	}
	if _, err := h.SaveCustom(Custom{ID: "break-in", Name: "x", Query: `Syslog`, Sev: 1, Every: 5, Back: 5}); err == nil {
		t.Error("one of Watch's own rules was replaced")
	}
}

func TestOwnRuleGrouped(t *testing.T) {
	h := hub(t)
	h.Demo()
	if _, err := h.SaveCustom(Custom{Name: "Blocked", Query: `CommonSecurityLog | where DeviceAction == "Deny"`, Sev: 1, Every: 5, Back: 60, Over: 23, On: true}); err != nil {
		t.Fatal(err)
	}
	h.runCustom(time.Now())
	a := h.alerts[len(h.alerts)-1]
	if a.Title != "Blocked" || a.Dev != demoID || len(a.Found.Rows) != 24 {
		t.Fatalf("%+v", a)
	}
	h.set.Custom[0].Over, h.set.Custom[0].Ran = 24, time.Time{}
	n := len(h.alerts)
	_ = h.CloseAlert(a.ID, "resolved", "", "")
	if h.runCustom(time.Now()); len(h.alerts) != n {
		t.Error("24 rows is not more than 24")
	}
}

func TestAutomationAndNotifications(t *testing.T) {
	h := hub(t)
	var said []string
	h.show = func(title, text, link string) { said = append(said, title+"|"+text) }
	var sent []string
	h.hand = func(a *Alert, owner string) error { sent = append(sent, a.Rule+">"+owner); return nil }
	for _, u := range []Auto{
		{Name: "a", On: true, Rule: "break-in", Do: "respond", Value: "p1"},
		{Name: "b", On: true, Rule: "new-user", Do: "close", Value: "expected"},
		{Name: "c", On: true, Text: "SCAN", Do: "severity", Value: "critical"},
		{Name: "d", On: false, Do: "respond"},
	} {
		if _, err := h.SaveAuto(u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.SaveAuto(Auto{Name: "hide everything", On: true, Do: "close", Value: "expected"}); err == nil {
		t.Error("an automation may not close every alert")
	}
	h.Demo()
	if len(sent) != 1 || sent[0] != "break-in>p1" {
		t.Error(sent)
	}
	for _, a := range h.alerts {
		if a.Rule == "new-user" && (a.Status != "closed" || !strings.Contains(a.Note, `"b"`)) {
			t.Errorf("not closed: %+v", a)
		}
	}
	h.show = nil
	if h.notes == nil {
		t.Fatal("no notifications in line")
	}
	got := make(chan string, 5)
	h.show = func(title, text, link string) { got <- title + "|" + text + "|" + link }
	h.tell()
	h.tell()
	select {
	case s := <-got:
		if !strings.Contains(s, "new alerts|") || !strings.HasSuffix(s, "#alerts") {
			t.Error(s)
		}
	case <-time.After(time.Second):
		t.Fatal("nothing shown")
	}
	if len(got) != 0 {
		t.Error("more than one notification")
	}
	h.set.Notify = 0
	h.set.Autos = nil
	h.notes = nil
	h.Demo()
	if len(h.notes) != 0 {
		t.Error("notifications are off")
	}
}

func TestRoles(t *testing.T) {
	h := hub(t)
	h.Demo()
	a := &App{h: h, n: &Net{h: h}, token: "k", home: t.TempDir()}
	srv := a.Server()
	call := func(path, body string) (int, string) {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = "127.0.0.1:8795"
		r.Header.Set("X-Token", "k")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	as := func(role string) {
		b, _ := json.Marshal(Team{Current: "p", People: []Person{{"p", "Pat", role}}})
		_ = os.WriteFile(filepath.Join(a.home, "people.json"), b, 0o600)
	}
	if c, b := call("/api/rule", `{"id":"break-in","on":"yes"}`); c != http.StatusOK {
		t.Error("nobody set up: everything is allowed", b)
	}
	serious, light := "", ""
	for _, x := range h.alerts {
		if x.Sev >= sevHigh {
			serious = x.ID
		} else {
			light = x.ID
		}
	}
	as("junior")
	for _, p := range []string{"/api/rule", "/api/mute/remove", "/api/settings", "/api/network", "/api/device/remove", "/api/custom/save", "/api/auto/save", "/api/custom/drop", "/api/auto/drop", "/api/device/rename"} {
		if c, b := call(p, `{"id":"x"}`); c != 422 || !strings.Contains(b, "junior analyst can't") {
			t.Errorf("%s: %d %s", p, c, b)
		}
	}
	if c, b := call("/api/alert/close", `{"id":"`+serious+`","reason":"resolved"}`); c != 422 || !strings.Contains(b, "senior") {
		t.Error("junior closed a serious alert", b)
	}
	if c, b := call("/api/alert/close", `{"id":"`+light+`","reason":"resolved"}`); c != 200 {
		t.Error("junior can close a small one", b)
	}
	if c, b := call("/api/kql", `{"q":"Syslog | wher x"}`); c != 200 || !strings.Contains(b, `"mistake"`) {
		t.Error(c, b)
	}
	if c, b := call("/api/board/save", `{"v":"{\"name\":\"Mine\",\"tiles\":[{\"title\":\"t\",\"query\":\"Syslog\",\"draw\":\"table\"}]}"}`); c != 200 {
		t.Error(b)
	}
	as("manager")
	if c, _ := call("/api/rule", `{"id":"break-in","on":"yes"}`); c != 422 {
		t.Error("a manager doesn't change rules")
	}
	if c, _ := call("/api/alert/close", `{"id":"`+serious+`","reason":"resolved"}`); c != 200 {
		t.Error("a manager can close it")
	}
}

func TestHandoverOfOwnRule(t *testing.T) {
	x := &Alert{Dev: "x", Last: time.Now(), Found: &Found{Rows: [][]any{{"2026-12-27T10:00:00Z", "admin", "203.0.113.5", 4.0}}, Cols: cols("TimeGenerated:datetime Account IpAddress n:long")}}
	e := foundEvents(x)
	if len(e) != 1 || e[0].IP != "203.0.113.5" || e[0].Msg != "Account: admin  IpAddress: 203.0.113.5  n: 4" || e[0].T.Hour() != 10 {
		t.Errorf("%+v", e)
	}
}

// Watch reads PowerShell's log too. Its own notification must not look like an attack.
func TestNotificationIsNotSuspicious(t *testing.T) {
	for _, k := range []string{kScript, kProcess} {
		if got := fired(NewDetector(), Event{T: time.Now(), Src: "PowerShell", Kind: k, Msg: "powershell.exe -NoProfile -NonInteractive -Command " + toastScript, F: map[string]string{"path": "powershell.exe"}}); len(got) != 0 {
			t.Errorf("%s: %v", k, got)
		}
	}
}

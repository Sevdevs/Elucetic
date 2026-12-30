package main

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReadsMoreDevices(t *testing.T) {
	for _, c := range []struct{ raw, kind, user, ip, n string }{
		{"<38>Dec 27 01:00:00 web sshd[12]: message repeated 5 times: [ Failed password for root from 10.0.0.9 port 4022 ssh2]", kLoginFail, "root", "10.0.0.9", "5"},
		{"<86>Dec 27 01:00:00 ap dropbear[91]: Bad password attempt for 'root' from 10.0.0.9:51022", kLoginFail, "root", "10.0.0.9", ""},
		{"<86>Dec 27 01:00:00 ap dropbear[91]: Login attempt for nonexistent user from 10.0.0.9:51022", kLoginFail, "", "10.0.0.9", ""},
		{"<86>Dec 27 01:00:00 ap dropbear[91]: Password auth succeeded for 'root' from 10.0.0.9:51022", kLoginOK, "root", "10.0.0.9", ""},
		{"<86>Dec 27 01:00:00 ap dropbear[91]: Pubkey auth succeeded for 'root' with key sha1!! aa:bb from 10.0.0.9:51022", kLoginOK, "root", "10.0.0.9", ""},
		{"<30>system,error,critical login failure for user admin from 10.0.0.9 via winbox", kLoginFail, "admin", "10.0.0.9", ""},
		{"<30>system,info,account user admin logged in from 10.0.0.9 via ssh", kLoginOK, "admin", "10.0.0.9", ""},
		{"<30>Dec 27 01:00:00 NAS System: User [thandi] from [10.0.0.9] failed to log in via [DSM] due to authorization failure.", kLoginFail, "thandi", "10.0.0.9", ""},
		{"<30>Dec 27 01:00:00 NAS System: User [thandi] from [10.0.0.9] logged in successfully via [DSM].", kLoginOK, "thandi", "10.0.0.9", ""},
		{"<30>Dec 27 01:00:00 web vsftpd: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=bob rhost=10.0.0.9 user=bob", kLoginFail, "bob", "10.0.0.9", ""},
		{`<190>date=2026-12-27 type="event" subtype="vpn" action="ssl-login-fail" remip=10.0.0.9 user="sipho" msg="SSL user failed to logged in"`, kLoginFail, "sipho", "10.0.0.9", ""},
		{"<30>Dec 27 01:00:00 web app: the user bob from accounting likes fish", kOther, "", "", ""},
	} {
		e := parseSyslog(c.raw, time.Now())
		if e.Kind != c.kind || e.User != c.user || e.IP != c.ip || e.F["n"] != c.n {
			t.Errorf("%s\n  gave %s %q %q n=%q", c.raw, e.Kind, e.User, e.IP, e.F["n"])
		}
	}
	x := `<Event><System><Provider Name="S"/><EventID>4771</EventID><TimeCreated SystemTime="2026-12-27T01:00:00Z"/><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">ann</Data><Data Name="Status">%s</Data><Data Name="IpAddress">::ffff:10.0.0.9</Data></EventData></Event>`
	if e, _, ok := parseWindows(fmt.Sprintf(x, "0x18")); !ok || e.Kind != kLoginFail || e.User != "ann" || e.IP != "10.0.0.9" {
		t.Errorf("4771: %+v", e)
	}
	if e, _, _ := parseWindows(fmt.Sprintf(x, "0x12")); e.Kind != kOther {
		t.Errorf("4771 for another reason: %+v", e)
	}
}

// fired returns which rules a list of events sets off.
func fired(d *Detector, evs ...Event) map[string]string {
	out := map[string]string{}
	for i := range evs {
		for _, r := range rules {
			if r.check != nil {
				if h := r.check(d, &evs[i]); h != nil {
					out[r.ID] = h.Title
				}
			}
		}
	}
	return out
}

func login(t time.Time, ok bool, user, ip string, f map[string]string) Event {
	if f == nil {
		f = map[string]string{}
	}
	k := kLoginFail
	if ok {
		k = kLoginOK
	}
	return Event{T: t, Dev: "a", Src: "sshd", Kind: k, User: user, IP: ip, F: f}
}

func TestGuessingRules(t *testing.T) {
	now := time.Now()
	var slow, spread []Event
	for i := 0; i < 40; i++ {
		slow = append(slow, login(now.Add(time.Duration(i)*20*time.Minute), false, "bob", "10.0.0.9", nil))
	}
	if got := fired(NewDetector(), slow...); got["slow-guess"] == "" || got["brute-force"] != "" {
		t.Error("slow guessing:", got)
	}
	if got := fired(NewDetector(), slow[:20]...); len(got) != 0 {
		t.Error("twenty mistakes in a day:", got)
	}
	for i := 0; i < 12; i++ {
		spread = append(spread, login(now.Add(time.Duration(i)*20*time.Second), false, "Bob", fmt.Sprintf("10.0.%d.1", i%6), nil))
	}
	in := now.Add(5 * time.Minute)
	if got := fired(NewDetector(), append(spread, login(in, true, "bob", "10.9.9.9", nil))...); got["many-from"] == "" || !strings.Contains(got["break-in"], "6 addresses") {
		t.Error("spread guessing:", got)
	}
	if got := fired(NewDetector(), append(spread, login(in, true, "bob", "10.9.9.9", map[string]string{"method": "publickey"}))...); got["break-in"] != "" {
		t.Error("the owner's key:", got)
	}
	if got := fired(NewDetector(), login(now, false, "bob", "10.0.0.9", map[string]string{"n": "9"})); got["brute-force"] == "" {
		t.Error("repeated lines must count:", got)
	}
}

// An attacker can't hide by filling the memory with made-up addresses.
func TestAFloodDoesNotHideTheAttacker(t *testing.T) {
	d, now := NewDetector(), time.Now()
	for i := 0; i < 7; i++ {
		fired(d, login(now, false, "bob", "10.0.0.9", nil))
	}
	for i := 0; i < 90000; i++ {
		d.add(fmt.Sprintf("fail|a|x%d", i), now.Add(time.Second), "", 1, time.Minute)
	}
	d.forget(now.Add(-time.Hour))
	if len(d.seen) > maxKeys {
		t.Fatal("too much is kept:", len(d.seen))
	}
	if got := fired(d, login(now.Add(2*time.Second), false, "bob", "10.0.0.9", nil)); got["brute-force"] == "" {
		t.Error("the attacker was forgotten")
	}
}

func TestSuspiciousCommands(t *testing.T) {
	b64 := strings.Repeat("QUJD", 12)
	for s, want := range map[string]bool{"powershell -enc " + b64: true, "powershell -en " + b64: true, "powershell /e " + b64: true, "powershell -ec \"" + b64 + `"`: true, "powershell -ExecutionPolicy Bypass -File c:\\tools\\backup-everything-of-the-week.ps1": false} {
		if got := fired(NewDetector(), Event{T: time.Now(), Kind: kScript, Msg: s, F: map[string]string{}}); (got["bad-script"] != "") != want {
			t.Errorf("%s: %v", s, got)
		}
	}
	for s, want := range map[string]bool{"wmic shadowcopy delete": true, "vssadmin resize shadowstorage /for=c: /maxsize=401MB": true, `ntdsutil "ac i ntds" ifm "create full c:\x"`: true, "vssadmin list shadows": false} {
		if got := fired(NewDetector(), Event{T: time.Now(), Kind: kProcess, Msg: s, F: map[string]string{}}); (got["bad-command"] != "") != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func TestFrames(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("7 <1>abcd2026-12-27T01:00:00Z fw x: hello\n<5>line\n"))
	for _, want := range []string{"<1>abcd", "2026-12-27T01:00:00Z fw x: hello", "<5>line"} {
		if got, _ := readFrame(r); got != want {
			t.Errorf("%q, expected %q", got, want)
		}
	}
}

func TestSpreadGuessingKeepsTheFirstAddresses(t *testing.T) {
	h := hub(t)
	for i := 1; i <= 6; i++ {
		e := parseSyslog(fmt.Sprintf("<38>Dec 27 01:00:00 web sshd[1]: Failed password for bob from 198.51.100.%d port 5000 ssh2", i), time.Now())

		h.Ingest("x", []Event{e})
	}
	for _, a := range h.alerts {
		if a.Rule == "many-from" {
			if len(a.Events) != 6 || a.Events[0].IP != "198.51.100.1" {
				t.Fatalf("%+v", a.Events)
			}
			return
		}
	}
	t.Fatal("no alert")
}

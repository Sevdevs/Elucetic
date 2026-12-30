package main

import (
	"strings"
	"testing"
	"time"
)

func TestChecksAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range checks {
		if seen[c.ID] || c.Name == "" || c.Why == "" || c.Fix == "" || c.Sev == 0 || c.test == nil || topicNames[c.Topic] == "" {
			t.Errorf("%+v", c)
		}
		seen[c.ID] = true
		// With nothing known, no check may call it safe, and none may crash.
		for _, os := range []string{"windows", "linux"} {
			if r := c.test(&Facts{OS: os, Values: map[string]string{}}); r == good && c.ID != "old-services" {
				t.Error(c.ID, "is good while nothing is known")
			}
		}
	}
	if len(checks) < 125 {
		t.Error(len(checks))
	}
}

func TestMoreChecks(t *testing.T) {
	for _, c := range []struct{ os, id, key, val, want string }{
		{"windows", "win-ntlm", "ntlm-level", "", good}, {"windows", "win-ntlm", "ntlm-level", "2", bad}, {"windows", "win-ntlm", "ntlm-level", "5", good},
		{"windows", "win-idle", "idle-lock", "", bad}, {"windows", "win-idle", "idle-lock", "600", good}, {"windows", "win-idle", "idle-lock", "0", bad}, {"windows", "win-idle", "idle-lock", "3600", bad},
		{"windows", "win-tamper", "defender-tamper", "", unknown}, {"windows", "win-tamper", "defender-tamper", "5", good}, {"windows", "win-tamper", "defender-tamper", "4", bad},
		{"windows", "win-ps-policy", "ps-policy", "Bypass", bad}, {"windows", "win-ps-policy", "ps-policy", "", good},
		{"windows", "win-lockout", "pw-lockout", "0", bad}, {"windows", "win-lockout", "pw-lockout", "10", good},
		{"windows", "win-bitlocker", "bitlocker", "", unknown}, {"windows", "win-bitlocker", "bitlocker", "0", bad},
		{"linux", "lin-perf", "sysctl:kernel/perf_event_paranoid", "4", good}, {"linux", "lin-perf", "sysctl:kernel/perf_event_paranoid", "-1", bad},
		{"linux", "lin-shm", "mount:/dev/shm", "rw,nosuid,nodev", bad}, {"linux", "lin-shm", "mount:/dev/shm", "rw,noexec", good},
		{"linux", "lin-pw-days", "login:pass_max_days", "", bad}, {"linux", "lin-pw-days", "login:pass_max_days", "90", good},
	} {
		if r := result(Facts{OS: c.os, Values: map[string]string{c.key: c.val}}, c.id); r != c.want {
			t.Errorf("%s %q: %s, not %s", c.id, c.val, r, c.want)
		}
	}
	f := Facts{OS: "linux", Values: map[string]string{"ssh": "yes", "ssh:ciphers": "aes256-ctr,aes128-cbc", "ssh:macs": "", "ssh:kexalgorithms": "-diffie-hellman-group14-sha1"}}
	if result(f, "lin-ssh-ciphers") != bad || result(f, "lin-ssh-macs") != good || result(f, "lin-ssh-kex") != good {
		t.Error("ssh lists")
	}
}

func TestAudit(t *testing.T) {
	h := testHub(t)
	now := time.Now()
	if err := h.TakeFacts(localID, Facts{OS: "windows", Values: map[string]string{"fw:Public": "0", "uac": "1", "uac-ask": "5", "user-guest": "off"}}, now); err != nil {
		t.Fatal(err)
	}
	h.devs[localID].Last = now
	h.devs["x"] = &Device{ID: "x", Name: "<router>", Kind: "syslog", Last: now}
	h.alerts = append(h.alerts, &Alert{Title: "old", Sev: 4, Status: "open", Dev: localID, First: now.AddDate(0, 0, -5), Last: now}, &Alert{Sev: 3, Status: "closed", First: now.Add(-3 * time.Hour), Last: now, Closed: now.Add(-time.Hour)})
	for _, s := range standards {
		r, err := h.Audit(s.ID, 90, true, now)
		if err != nil {
			t.Fatal(err)
		}
		rows := r["rows"].([]reportRow)
		if len(rows) != len(s.Controls) {
			t.Error(s.ID, len(rows))
		}
		for _, c := range s.Controls {
			for _, x := range c.Topics {
				if topicNames[x] == "" && !strings.Contains("inventory monitoring incident files", x) {
					t.Error(s.ID, c.Ref, x)
				}
			}
		}
	}
	r, _ := h.Audit("iso27001", 90, true, now)
	by := map[string]reportRow{}
	for _, x := range r["rows"].([]reportRow) {
		by[x.Ref] = x
	}
	if by["A.8.20"].State != "open" || by["A.8.20"].Gaps[0].Sev != sevHigh {
		t.Errorf("a firewall that is off: %+v", by["A.8.20"])
	}
	if x := by["A.5.24 to A.5.26"]; x.State != "partly" || !strings.Contains(strings.Join(x.Seen, " "), "2 hours") {
		t.Errorf("%+v", x)
	}
	if by["A.5.9"].State != "partly" {
		t.Error("a device that is only known by its logs")
	}
	if _, err := h.Audit("x", 1, false, now); err == nil {
		t.Error("no such standard")
	}
}

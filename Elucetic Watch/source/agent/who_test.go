//go:build linux

package main

import (
	"strings"
	"testing"
)

func TestWhoRules(t *testing.T) {
	yes := func(p string) bool { return p != "/etc/rc.local" }
	s, err := whoRules([]string{"/srv/work"}, true, yes)
	if err != nil || !strings.Contains(s, "-w /srv/work -p wa -k elucetic\n") || !strings.Contains(s, "-w /etc/passwd -p wa") || strings.Contains(s, "rc.local") || !strings.Contains(s, "execve") || strings.Count(s, "-w /etc/cron.d ") != 1 {
		t.Error(s, err)
	}
	for _, bad := range []string{"/srv/my work", "/srv/x\n-D"} {
		if _, err := whoRules([]string{bad}, false, yes); err == nil && strings.Contains(bad, " ") {
			t.Error(bad)
		}
	}
}

func TestWhoFromAudit(t *testing.T) {
	a := newAudit()
	var out []Line
	for _, l := range strings.Split(`type=SYSCALL msg=audit(1767117600.123:42): arch=c000003e syscall=257 success=yes exit=3 items=2 ppid=1 pid=9 auid=1 uid=0 comm="vi" exe="/usr/bin/vim" key="elucetic"
type=CWD msg=audit(1767117600.123:42): cwd="/srv/work"
type=PATH msg=audit(1767117600.123:42): item=0 name="/srv/work/" inode=1 nametype=PARENT
type=PATH msg=audit(1767117600.123:42): item=1 name="plan.txt" inode=2 nametype=CREATE
type=PROCTITLE msg=audit(1767117600.123:42): proctitle=7669
type=SYSCALL msg=audit(1767117601.123:43): success=yes uid=0 exe="/usr/bin/rm" key="other"
type=PATH msg=audit(1767117601.123:43): item=1 name="/x" nametype=DELETE
type=EOE msg=audit(1767117601.123:43):`, "\n") {
		out = append(out, a.text(l)...)
	}
	if len(out) != 1 || out[0].F["path"] != "/srv/work/plan.txt" || out[0].F["with"] != "/usr/bin/vim" || !strings.HasSuffix(out[0].F["user"], " as root") {
		t.Errorf("%+v", out)
	}
}

func TestLogGroup(t *testing.T) {
	b := reLogGroup.ReplaceAllString("a = 1\nlog_group = root  \nb = 2\n", "log_group = elucetic-agent")
	if b != "a = 1\nlog_group = elucetic-agent\nb = 2\n" {
		t.Errorf("%q", b)
	}
}

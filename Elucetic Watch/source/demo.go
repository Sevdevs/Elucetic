package main

// The practice attack: made-up log lines from a made-up server, sent through the
// same reader and rules as real ones. Nothing is attacked and nothing is saved.

import (
	"fmt"
	"time"
)

func (h *Hub) Demo() {
	_ = h.Remove(demoID)
	h.mu.Lock()
	h.devs[demoID] = &Device{ID: demoID, Name: "Demo server", Kind: "demo", IP: "192.0.2.10", Added: time.Now(), Last: time.Now(),
		Health: &Health{CPU: 23, Mem: 41, Disk: 58, Uptime: 912000, OS: "Made-up Linux server"}, Sources: []Source{{Name: "Practice log lines", OK: true}}}
	h.mu.Unlock()
	t := time.Now().Add(-9 * time.Minute)
	var evs []Event
	add := func(gap time.Duration, prog, format string, a ...any) {
		t = t.Add(gap)
		evs = append(evs, parseAgent(AgentLine{T: t, Prog: prog, UID: "0", Msg: fmt.Sprintf(format, a...)}, time.Now()))
	}
	add(0, "sshd", "Accepted publickey for thandi from 192.0.2.44 port 50122 ssh2")
	add(5*time.Second, "sudo", "  thandi : TTY=pts/0 ; PWD=/home/thandi ; USER=root ; COMMAND=/usr/bin/apt upgrade")
	for i := 0; i < 24; i++ {
		add(300*time.Millisecond, "kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.77 DST=192.0.2.10 LEN=44 PROTO=TCP SPT=41822 DPT=%d SYN", []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200}[i])
	}
	for i, u := range []string{"admin", "test", "oracle", "postgres", "git", "ubuntu", "backup", "backup", "backup", "backup", "backup"} {
		inv := "invalid user "
		if i > 5 {
			inv = ""
		}
		add(4*time.Second, "sshd", "Failed password for %s%s from 203.0.113.77 port %d ssh2", inv, u, 41900+i)
	}
	add(6*time.Second, "sshd", "Accepted password for backup from 203.0.113.77 port 41950 ssh2")
	add(40*time.Second, "sudo", "  backup : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
	add(25*time.Second, "useradd", "new user: name=svc-update, UID=1007, GID=1007, home=/home/svc-update, shell=/bin/bash, from=/dev/pts/2")
	add(3*time.Second, "usermod", "add 'svc-update' to group 'sudo'")
	add(20*time.Second, "crontab", "(root) REPLACE (root)")
	add(30*time.Second, "systemd", "Stopped rsyslog.service - System Logging Service.")
	h.Ingest(demoID, evs)
}

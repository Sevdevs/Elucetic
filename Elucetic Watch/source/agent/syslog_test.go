//go:build linux

package main

import (
	"testing"
	"time"
)

func TestReadSyslog(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 5, 0, 0, time.Local)
	for _, x := range []struct {
		s, prog, msg string
		keep         bool
	}{
		{"Dec 31 23:59:58 alp auth.info sshd[231]: Failed password for root from 203.0.113.9 port 4 ssh2", "sshd", "Failed password for root from 203.0.113.9 port 4 ssh2", true},
		{"Jan  1 00:01:02 alp daemon.info crond[9]: USER root pid 1", "crond", "", false},
		{"Jan  1 00:01:02 alp daemon.err foo: broken", "foo", "broken", true},
		{"2026-12-31T23:59:58.1+02:00 host sudo: ann : TTY=pts/0", "sudo", "ann : TTY=pts/0", true},
		{"rubbish", "", "", false},
	} {
		l, keep := readSyslog(x.s, now)
		if keep != x.keep || keep && (l.Prog != x.prog || l.Msg != x.msg || l.T.After(now) || now.Sub(l.T) > 48*time.Hour) {
			t.Errorf("%s: %+v %v", x.s, l, keep)
		}
	}
}

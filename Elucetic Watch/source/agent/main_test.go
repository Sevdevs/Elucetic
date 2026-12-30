//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A stand-in journalctl that prints real journal lines, once.
func TestFollowsTheJournal(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
echo "$@" >> ` + dir + `/args
cat <<'X'
{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1798326000000000","_UID":"0","SYSLOG_IDENTIFIER":"sshd","PRIORITY":"6","_TRANSPORT":"syslog","MESSAGE":"Accepted password for a from 10.0.0.1 port 1 ssh2"}
{"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1798326001000000","_UID":"1000","SYSLOG_IDENTIFIER":"chatty","PRIORITY":"6","_TRANSPORT":"journal","MESSAGE":"nothing of interest"}
{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1798326002000000","SYSLOG_IDENTIFIER":"kernel","PRIORITY":"6","_TRANSPORT":"kernel","MESSAGE":"[UFW BLOCK] SRC=1.2.3.4 DST=10.0.0.1"}
{"__CURSOR":"c4","__REALTIME_TIMESTAMP":"1798326003000000","_UID":"1000","SYSLOG_IDENTIFIER":"sudo","PRIORITY":"6","_TRANSPORT":"syslog","MESSAGE":[104,105,255]}
not json
X
`
	bin := filepath.Join(dir, "journalctl")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out := make(chan Line, 10)
	var s source
	if c := s.journal(bin, "c0", out); c != "c4" {
		t.Fatalf("stopped at %q", c)
	}
	close(out)
	var got []Line
	for l := range out {
		got = append(got, l)
	}
	if len(got) != 3 || got[0].UID != "0" || got[1].UID != "0" || got[2].UID != "1000" || got[2].Msg != "hi\xff" || got[0].T.Year() != 2026 {
		t.Fatalf("%+v", got)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if want := "-o json -f --no-pager -q --no-tail --after-cursor=c0\n"; string(args) != want {
		t.Fatalf("%q", args)
	}
}

func TestSeesChangedFiles(t *testing.T) {
	c := changes(map[string]string{"/a": "1", "/b": "1"}, map[string]string{"/a": "2", "/c": "1"})
	if len(c) != 3 || c[0].Msg != "/a was changed" || c[1].Msg != "/b was deleted" || c[2].Msg != "/c was added" {
		t.Fatalf("%+v", c)
	}
}

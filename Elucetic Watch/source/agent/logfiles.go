package main

// Log files that programs write themselves: the usual places of web servers, the audit
// log, and the paths in logs.txt beside the agent's settings, one a line. As with
// folders.txt, only an administrator of this computer can change that list.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"elucetic-watch/logfile"
)

var usualLogs = map[string][]string{
	"linux":   {"/var/log/nginx/*access*log", "/var/log/apache2/*access*log", "/var/log/httpd/*access_log", "/var/log/audit/audit.log"},
	"windows": {`C:\inetpub\logs\LogFiles\*\u_ex*.log`},
}

func listed(path string) (l []string) {
	b, _ := os.ReadFile(path)
	return strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n")
}

func logFiles(dir string, out chan<- Line) {
	memory := filepath.Join(dir, "logs.json")
	var places map[string]logfile.Place
	if b, err := os.ReadFile(memory); err == nil {
		_ = json.Unmarshal(b, &places)
	}
	told := map[string]string{}
	au := newAudit()
	for ; ; time.Sleep(5 * time.Second) {
		own, err := logfile.Clean(listed(filepath.Join(dir, "logs.txt")))
		if err != nil {
			if told[""] != err.Error() {
				say("logs.txt:", err)
				told[""] = err.Error()
			}
			own = nil
		}
		now, ls, notes := logfile.Read(append(append([]string{}, usualLogs[runtime.GOOS]...), own...), places)
		for _, p := range own {
			if n := notes[p]; n != "" && told[p] != n {
				say(p+":", n)
			}
			told[p] = notes[p]
		}
		var send []Line
		for _, l := range ls {
			if strings.HasSuffix(l.File, "/audit.log") {
				send = append(send, au.text(l.Text)...)
				continue
			}
			text := l.Text
			if len(text) > 4000 {
				text = text[:4000]
			}
			send = append(send, Line{T: l.T, Prog: filepath.Base(l.File), UID: "file", Msg: text, Kind: l.Kind, F: l.F})
		}
		if len(send) > 0 { // the place moves on only once Watch has them
			sent := make(chan bool)
			send[len(send)-1].done = func(*State) { close(sent) }
			for _, l := range send {
				out <- l
			}
			<-sent
		}
		changed := len(now) != len(places)
		for p, x := range now {
			changed = changed || places[p] != x
		}
		places = now
		if changed {
			if err := save(memory, places); err != nil {
				say(err)
			}
		}
	}
}

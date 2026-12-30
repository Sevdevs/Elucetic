//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"elucetic-watch/logfile"
)

func defaultConfig() string { return "/var/lib/elucetic-agent/agent.json" }

func own(string, []string) bool { return false }

func lookInside() any { return readFacts("/") }

// ---- logs ----------------------------------------------------------------------

type source struct {
	mu    sync.Mutex
	mode  string
	fails string
}

func (s *source) set(mode, fails string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode, s.fails = mode, fails
}

func (s *source) state() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []map[string]any{{"name": s.mode, "ok": s.fails == "", "note": s.fails}, {"name": "System files", "ok": true}}
}

func (s *source) follow(st State, out chan<- Line) {
	cursor := st.Cursor
	for {
		if p, err := exec.LookPath("journalctl"); err == nil {
			s.set("Journal", "")
			cursor = s.journal(p, cursor, out)
		} else {
			s.set("System log", "")
			s.logs(out)
		}
		time.Sleep(10 * time.Second)
	}
}

// Where the system's log is on a Linux without systemd, such as Alpine.
var systemLogs = []string{"/var/log/messages", "/var/log/auth.log", "/var/log/secure"}

// logs follows those files. They don't say who wrote a line, so they are believed as much
// as the syslog of a router: a user of this computer can make one up.
func (s *source) logs(out chan<- Line) {
	memory := filepath.Join(filepath.Dir(configPath), "syslog.json")
	var places map[string]logfile.Place
	if b, err := os.ReadFile(memory); err == nil {
		_ = json.Unmarshal(b, &places)
	}
	for ; ; time.Sleep(3 * time.Second) {
		now, ls, notes := logfile.Read(systemLogs, places)
		can := false
		for _, p := range systemLogs {
			can = can || now[p].ID != 0
		}
		if can {
			s.set("System log", "")
		} else if n := notes[systemLogs[0]]; n != "" {
			s.set("System log", systemLogs[0]+": "+n)
		}
		var send []Line
		for _, x := range ls {
			if l, ok := readSyslog(x.Text, time.Now()); ok {
				send = append(send, l)
			}
		}
		if len(send) > 0 { // the place moves on only once Watch has them
			sent := make(chan bool)
			send[len(send)-1].done = func(*State) { close(sent) }
			for _, l := range send {
				out <- l
			}
			<-sent
		}
		if !maps.Equal(now, places) {
			if err := save(memory, now); err != nil {
				say(err)
			}
		}
		places = now
	}
}

// busybox writes "Dec 30 10:00:00 host auth.info sshd[12]: text"; others leave out auth.info or write a whole date.
var reSyslog = regexp.MustCompile(`^(\w{3} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ (?:[a-z0-9]+\.([a-z]+) )?([^\s:\[]+)(?:\[\d+\])?: (.*)$`)

func readSyslog(s string, now time.Time) (l Line, keep bool) {
	m := reSyslog.FindStringSubmatch(s)
	if m == nil {
		return
	}
	at, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		at, _ = time.ParseInLocation("Jan _2 15:04:05", m[1], now.Location())
		at = at.AddDate(now.Year(), 0, 0)
		if at.After(now.Add(24 * time.Hour)) { // December, read in January
			at = at.AddDate(-1, 0, 0)
		}
	}
	l = Line{T: at, Prog: m[3], UID: "0", Msg: m[4]}
	switch m[2] {
	case "warn", "warning", "err", "error", "crit", "alert", "emerg", "panic":
		keep = true
	}
	keep = (keep || wanted.MatchString(l.Prog) || l.Prog == "kernel" && strings.Contains(l.Msg, " SRC=")) && l.Prog != "elucetic-agent"
	if len(l.Msg) > 4000 {
		l.Msg = l.Msg[:4000]
	}
	return l, keep && l.Msg != ""
}

func (s *source) journal(bin, cursor string, out chan<- Line) string {
	args := []string{"-o", "json", "-f", "--no-pager", "-q", "--no-tail"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--since=-1h")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cmd := exec.CommandContext(ctx, bin, args...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	p, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		s.set("Journal", err.Error())
		return cursor
	}
	r := bufio.NewReaderSize(p, 256<<10)
	au := newAudit()
	for {
		b, err := r.ReadBytes('\n')
		if len(b) > 1 && len(b) < 1<<20 {
			if ls, at := au.journal(b); at != "" {
				cursor = at
				for _, l := range ls {
					l.done = func(st *State) { st.Cursor = at }
					out <- l
				}
			} else if l, at, ok := readJournal(b); ok {
				cursor = at
				l.done = func(st *State) { st.Cursor = at }
				out <- l
			}
		}
		if err != nil {
			break
		}
	}
	stop()
	_ = cmd.Wait()
	s.set("Journal", "the journal stopped: "+strings.TrimSpace(errOut.String()))
	if strings.Contains(errOut.String(), "cursor") { // the journal was cleaned up past our place in it
		return ""
	}
	return cursor
}

var wanted = regexp.MustCompile(`^(sshd.*|dropbear|sudo|su|login|gdm.*|user(add|del|mod)|adduser|group(add|del|mod)|gpasswd|passwd|chpasswd|crontab|auditd|polkitd|pkexec|fail2ban.*|vsftpd|proftpd|pure-ftpd|dovecot|cockpit.*)$`)

// readJournal keeps what matters for security, and any warning or error.
func readJournal(b []byte) (l Line, cursor string, keep bool) {
	var j map[string]json.RawMessage
	if json.Unmarshal(b, &j) != nil {
		return Line{}, "", false
	}
	str := func(k string) string {
		var s string
		if json.Unmarshal(j[k], &s) == nil {
			return s
		}
		var raw []int // text with odd bytes comes as a list of numbers
		if json.Unmarshal(j[k], &raw) == nil {
			o := make([]byte, 0, len(raw))
			for _, n := range raw {
				o = append(o, byte(n))
			}
			return string(o)
		}
		return ""
	}
	us, _ := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
	l = Line{T: time.UnixMicro(us), Prog: str("SYSLOG_IDENTIFIER"), UID: str("_UID"), Msg: str("MESSAGE")}
	if l.Prog == "" {
		l.Prog = str("_COMM")
	}
	if str("_TRANSPORT") == "kernel" {
		l.UID = "0"
	} else if l.UID == "" {
		l.UID = "unknown"
	}
	pri, err := strconv.Atoi(str("PRIORITY"))
	keep = err == nil && pri <= 4 || wanted.MatchString(l.Prog) ||
		l.Prog == "kernel" && strings.Contains(l.Msg, " SRC=") || l.Prog == "systemd" && strings.HasPrefix(l.Msg, "Stopped ")
	if l.Prog == "elucetic-agent" {
		keep = false
	}
	if len(l.Msg) > 4000 {
		l.Msg = l.Msg[:4000]
	}
	return l, str("__CURSOR"), keep && l.Msg != ""
}

// ---- files ---------------------------------------------------------------------

// Files that decide who can log in and what starts by itself. All readable by anyone.
var watched = []string{"/etc/passwd", "/etc/group", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/etc/ld.so.preload", "/etc/crontab", "/etc/cron.d/*",
	"/etc/cron.daily/*", "/etc/cron.hourly/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/profile", "/etc/profile.d/*", "/etc/rc.local", "/etc/pam.d/*"}

func hashFiles() map[string]string {
	out := map[string]string{}
	for _, g := range watched {
		ps, _ := filepath.Glob(g)
		for _, p := range ps {
			st, err := os.Stat(p)
			if err != nil || !st.Mode().IsRegular() || st.Size() > 4<<20 {
				continue
			}
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			s := sha256.Sum256(b)
			out[p] = hex.EncodeToString(s[:16])
		}
	}
	return out
}

func systemFiles(old map[string]string) (now map[string]string, news []Line) {
	if now = hashFiles(); old != nil {
		news = changes(old, now)
	}
	return
}

func changes(old, now map[string]string) (out []Line) {
	add := func(p, what string) {
		out = append(out, Line{T: time.Now(), Prog: "files", UID: "0", File: p, Msg: p + " " + what})
	}
	for p, s := range now {
		if o, ok := old[p]; !ok {
			add(p, "was added")
		} else if o != s {
			add(p, "was changed")
		}
	}
	for p := range old {
		if _, ok := now[p]; !ok {
			add(p, "was deleted")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return
}

// ---- health --------------------------------------------------------------------

var cpuBusy, cpuAll uint64

func readHealth() map[string]any {
	h := map[string]any{}
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		var all, idle uint64
		for i, f := range strings.Fields(strings.SplitN(string(b), "\n", 2)[0])[1:] {
			n, _ := strconv.ParseUint(f, 10, 64)
			if i < 8 {
				all += n
			}
			if i == 3 || i == 4 {
				idle += n
			}
		}
		busy := all - idle
		if all > cpuAll {
			h["cpu"] = int((busy - cpuBusy) * 100 / (all - cpuAll))
		}
		cpuBusy, cpuAll = busy, all
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		m := map[string]int{}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 1 {
				m[f[0]], _ = strconv.Atoi(f[1])
			}
		}
		if t := m["MemTotal:"]; t > 0 {
			h["mem"] = (t - m["MemAvailable:"]) * 100 / t
		}
	}
	var s syscall.Statfs_t
	if syscall.Statfs("/", &s) == nil && s.Blocks > 0 {
		h["disk"] = int((s.Blocks - s.Bavail) * 100 / s.Blocks)
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		h["uptime"] = int64(f)
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		if m := regexp.MustCompile(`(?m)^PRETTY_NAME="?([^"\n]+)`).FindSubmatch(b); m != nil {
			h["os"] = string(m[1])
		}
	}
	return h
}

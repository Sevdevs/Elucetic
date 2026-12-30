//go:build linux

package main

// Programs that start, from the kernel's audit log: it says so when an administrator told
// it to (a rule for execve), and who changed a watched file (who.go). One start is several records with the same number.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	reAuditID = regexp.MustCompile(`^(?:type=(\S+) )?(?:msg=)?audit\((\d+)\.(\d+):(\d+)\):? ?`)
	reAuditKV = regexp.MustCompile(`([A-Za-z_][\w-]*(?:\[\d+\])?)=("[^"]*"|\S*)`)
)

type started struct {
	at   time.Time
	call map[string]string
	exec map[string]string
	cwd  string
	path []string
}

type audit struct {
	open  map[string]*started
	names map[string]string
}

func newAudit() *audit { return &audit{open: map[string]*started{}, names: map[string]string{}} }

// take adds a record and returns the starts that are complete.
func (a *audit) take(kind, id, text string, at time.Time) (out []Line) {
	switch kind {
	case "SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "EOE":
	default:
		return
	}
	s := a.open[id]
	if s == nil {
		if kind == "EOE" || kind == "PROCTITLE" || kind == "CWD" || kind == "PATH" {
			return
		}
		if len(a.open) > 500 { // records got lost
			a.open = map[string]*started{}
		}
		s = &started{at: at}
		a.open[id] = s
	}
	switch kind {
	case "SYSCALL":
		s.call = auditKV(text)
	case "EXECVE":
		s.exec = auditKV(text)
	case "CWD":
		s.cwd = auditText(auditKV(text)["cwd"])
	case "PATH":
		if m := auditKV(text); m["nametype"] != "PARENT" && m["name"] != "(null)" && len(s.path) < 20 {
			s.path = append(s.path, auditText(m["name"]))
		}
	default:
		delete(a.open, id)
		out = append(out, a.changed(s)...)
		if l, ok := a.line(s); ok {
			out = append(out, l)
		}
	}
	return
}

func auditKV(s string) map[string]string {
	m := map[string]string{}
	for _, x := range reAuditKV.FindAllStringSubmatch(s, -1) {
		if _, twice := m[x[1]]; !twice {
			m[x[1]] = x[2]
		}
	}
	return m
}

// auditText: in quotes as it is, otherwise in hexadecimal.
func auditText(s string) string {
	if strings.HasPrefix(s, `"`) {
		return strings.Trim(s, `"`)
	}
	if b, err := hex.DecodeString(s); err == nil && len(s) > 0 {
		return strings.ToValidUTF8(strings.ReplaceAll(string(b), "\x00", " "), "\uFFFD")
	}
	return s
}

var reArg = regexp.MustCompile(`^a(\d+)(?:\[(\d+)\])?$`)

func (a *audit) line(s *started) (Line, bool) {
	if s.call == nil || s.exec == nil || s.call["success"] == "no" {
		return Line{}, false
	}
	type piece struct{ n, m int }
	var ps []piece
	text := map[piece]string{}
	for k, v := range s.exec {
		if m := reArg.FindStringSubmatch(k); m != nil {
			n, _ := strconv.Atoi(m[1])
			i, _ := strconv.Atoi(m[2])
			ps = append(ps, piece{n, i})
			text[piece{n, i}] = v
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].n < ps[j].n || ps[i].n == ps[j].n && ps[i].m < ps[j].m })
	f := map[string]string{"type": "EXECVE", "Image": auditText(s.call["exe"]), "CurrentDirectory": s.cwd, "User": a.user(s.call["uid"]), "LogonId": s.call["auid"]}
	var args []string
	for i, p := range ps {
		v := auditText(text[p])
		if i > 0 && ps[i-1].n == p.n { // a very long one comes in pieces
			args[len(args)-1] += v
			continue
		}
		args = append(args, v)
	}
	line := strings.Join(args, " ")
	if len(line) > 8000 {
		line = line[:8000]
	}
	f["CommandLine"] = line
	for i, v := range args {
		if i < 12 && len(v) < 500 {
			f["a"+strconv.Itoa(i)] = v
		}
	}
	if c, err := os.ReadFile(filepath.Join("/proc", filepath.Base(s.call["ppid"]), "comm")); err == nil { // its path is only for its owner
		f["ParentImage"] = "/" + strings.TrimSpace(string(c))
	}
	for k, v := range f {
		if v == "" {
			delete(f, k)
		}
	}
	return Line{T: s.at, Prog: "programs", UID: "0", Msg: line, Kind: "linux-program", F: f}, line != "" && !strings.HasPrefix(f["Image"], "/opt/elucetic-agent/")
}

// changed: a start of a program has its own line; this is for the rules of who.go.
func (a *audit) changed(s *started) (out []Line) {
	if s.call == nil || s.exec != nil || strings.Trim(s.call["key"], `"`) != whoKey || s.call["success"] == "no" {
		return
	}
	by := a.user(s.call["uid"])
	if id := s.call["auid"]; id != "" && id != "4294967295" && id != "unset" && id != s.call["uid"] { // sudo: who signed in
		by = a.user(id) + " as " + by
	}
	for _, p := range s.path {
		if !strings.HasPrefix(p, "/") {
			p = filepath.Join(s.cwd, p)
		}
		out = append(out, Line{T: s.at, Prog: "who", UID: "0", Msg: p, Kind: "who", F: map[string]string{"path": p, "user": by, "with": auditText(s.call["exe"])}})
	}
	return
}

func (a *audit) user(uid string) string {
	n, ok := a.names[uid]
	if !ok {
		n = uid
		if u, err := user.LookupId(uid); err == nil {
			n = u.Username
		}
		a.names[uid] = n
	}
	return n
}

// auditLine reads a line of audit.log or a message of the journal.
func (a *audit) text(s string) []Line {
	m := reAuditID.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	sec, _ := strconv.ParseInt(m[2], 10, 64)
	ms, _ := strconv.ParseInt(m[3], 10, 64)
	return a.take(m[1], m[4], s[len(m[0]):], time.UnixMilli(sec*1000+ms))
}

// journal takes a line of the journal that comes from the kernel's audit log. at is
// empty for any other line.
func (a *audit) journal(b []byte) (out []Line, at string) {
	if !strings.Contains(string(b), `"_TRANSPORT":"audit"`) && !strings.Contains(string(b), `"_TRANSPORT" : "audit"`) {
		return nil, ""
	}
	var j struct {
		Message any    `json:"MESSAGE"`
		Kind    string `json:"_AUDIT_TYPE_NAME"`
		ID      string `json:"_AUDIT_ID"`
		Cursor  string `json:"__CURSOR"`
		At      string `json:"__REALTIME_TIMESTAMP"`
	}
	if json.Unmarshal(b, &j) != nil {
		return nil, ""
	}
	s, _ := j.Message.(string)
	kind, rest, _ := strings.Cut(s, " ")
	if j.Kind == "" {
		j.Kind = kind
	}
	us, _ := strconv.ParseInt(j.At, 10, 64)
	return a.take(j.Kind, j.ID, rest, time.UnixMicro(us)), j.Cursor
}

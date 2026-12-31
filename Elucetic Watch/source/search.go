package main

// Searching. The newest matches are wanted, so files are read from their end
// back and the reading stops when there are enough. A line is only taken apart
// when its raw text could match, which is what keeps a search through days of
// logs quick.

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Query struct {
	Text, Dev, Kind string
	Before          uint64
	From            time.Time
	Limit           int
}

func (q Query) match(e *Event, words []string) bool {
	if (q.Before > 0 && e.ID >= q.Before) || (q.Dev != "" && e.Dev != q.Dev) || (q.Kind != "" && !kindIs(e.Kind, q.Kind)) || (!q.From.IsZero() && e.T.Before(q.From)) {
		return false
	}
	for _, w := range words {
		if !contains(e, w) {
			return false
		}
	}
	return true
}

func contains(e *Event, w string) bool {
	if hasFold(e.Msg, w) || hasFold(e.User, w) || hasFold(e.IP, w) || hasFold(e.Src, w) {
		return true
	}
	for _, v := range e.F {
		if hasFold(v, w) {
			return true
		}
	}
	return false
}

// hasFold: does s contain w, whatever the capitals? w is in lower case. Plain
// text, nearly every log line, is compared in place; only others are converted.
func hasFold(s, w string) bool {
	if w == "" {
		return true
	}
	if ascii(s) {
		return indexFold(s, w) >= 0
	}
	return strings.Contains(strings.ToLower(s), w)
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// indexFold finds w (lower case) in s, ignoring the case of the letters A to Z.
func indexFold[T string | []byte](s T, w string) int {
	c := w[0]
	for i := 0; i+len(w) <= len(s); i++ {
		if lower(s[i]) != c {
			continue
		}
		j := 1
		for j < len(w) && lower(s[i+j]) == w[j] {
			j++
		}
		if j == len(w) {
			return i
		}
	}
	return -1
}

func lower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 32
	}
	return b
}

// The groups offered as filters on the Logs screen.
var kindGroups = map[string][]string{
	"logins":   {kLoginOK, kLoginFail, kLocked},
	"failed":   {kLoginFail, kLocked, kSudoFail},
	"accounts": {kUserAdd, kUserDel, kAdminAdd, kGroupAdd, kPassword},
	"firewall": {kBlock, kAllow},
	"changes":  {kService, kTask, kFile, kStart, kConfig, kAuditOff, kClock, kCleared, kLogStop, kAVOff, kPort, kWeaker, kSoftware, kWeak},
	"commands": {kProcess, kScript, kSudo, kSudoFail},
}

func kindIs(k, want string) bool {
	if g, ok := kindGroups[want]; ok {
		for _, x := range g {
			if x == k {
				return true
			}
		}
		return false
	}
	return k == want
}

// Search returns the newest matches first. It looks in memory, then in the files.
func (s *Store) Search(q Query) []Event {
	out, files := s.searchMemory(&q)
	if len(files) == 0 || len(out) >= q.Limit {
		return out
	}
	words, raw := strings.Fields(strings.ToLower(q.Text)), newSieve(q)
	for _, n := range files {
		// A line is in the file of the day it arrived, which is not before the day
		// it is about. A device's clock may be wrong, so there is a day to spare.
		if d, err := time.ParseInLocation("2006-01-02", reDay.FindStringSubmatch(n)[1], time.Local); err == nil && !q.From.IsZero() && d.AddDate(0, 0, 2).Before(q.From) {
			break
		}
		_ = backwards(filepath.Join(s.dir, n), func(line []byte) bool {
			if !raw.could(line) {
				return true
			}
			var e Event
			if json.Unmarshal(line, &e) == nil && e.ID > 0 && q.match(&e, words) {
				out = append(out, e)
			}
			return len(out) < q.Limit
		})
		if len(out) >= q.Limit {
			break
		}
	}
	return out
}

// SearchMemory looks only at the newest events, without touching the disk.
func (s *Store) SearchMemory(q Query) []Event {
	out, _ := s.searchMemory(&q)
	return out
}

// searchMemory also returns the files that may hold more, and points q at them.
func (s *Store) searchMemory(q *Query) (out []Event, files []string) {
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 200
	}
	s.mu.Lock()
	ring, all := s.ring, s.all // events in it never change, so it can be read while new ones arrive
	if !all {
		files = s.files()
	}
	s.mu.Unlock()
	words := strings.Fields(strings.ToLower(q.Text))
	out = []Event{}
	for i := len(ring) - 1; i >= 0 && len(out) < q.Limit; i-- {
		if q.match(&ring[i], words) {
			out = append(out, ring[i])
		}
	}
	if len(ring) == 0 {
		return out, nil
	}
	if q.Before == 0 || q.Before > ring[0].ID {
		q.Before = ring[0].ID
	}
	return out, files
}

// sieve rules lines out by their raw text. It may let a line through that
// doesn't match, never the other way round.
type sieve struct {
	before uint64
	dev    []byte
	kinds  [][]byte
	words  []string
}

var rePlain = regexp.MustCompile(`^[a-z0-9._:/@-]+$`) // looks the same in JSON as in the event

func newSieve(q Query) sieve {
	v := sieve{before: q.Before}
	if q.Dev != "" && rePlain.MatchString(strings.ToLower(q.Dev)) {
		v.dev = []byte(`"dev":"` + q.Dev + `"`)
	}
	if q.Kind != "" {
		g, ok := kindGroups[q.Kind]
		if !ok {
			g = []string{q.Kind}
		}
		for _, k := range g {
			v.kinds = append(v.kinds, []byte(`"kind":"`+k+`"`))
		}
	}
	for _, w := range strings.Fields(strings.ToLower(q.Text)) {
		if rePlain.MatchString(w) && !strings.ContainsAny(w, "ki") { // K and I have forms outside ASCII that become plain letters
			v.words = append(v.words, w)
		} else if rePlain.MatchString(w) {
			if part := longestPart(w); len(part) > 1 {
				v.words = append(v.words, part)
			}
		}
	}
	return v
}

// longestPart is the longest piece of a word without the letters k and i.
func longestPart(w string) (best string) {
	for _, p := range strings.FieldsFunc(w, func(r rune) bool { return r == 'k' || r == 'i' }) {
		if len(p) > len(best) {
			best = p
		}
	}
	return
}

func (v *sieve) could(line []byte) bool {
	if id, ok := lineID(line); ok && id >= v.before {
		return false
	}
	if v.dev != nil && !bytes.Contains(line, v.dev) {
		return false
	}
	if v.kinds != nil {
		found := false
		for _, k := range v.kinds {
			if found = bytes.Contains(line, k); found {
				break
			}
		}
		if !found {
			return false
		}
	}
	for _, w := range v.words {
		if indexFold(line, w) < 0 {
			return false
		}
	}
	return true
}

// lineID reads the number every line starts with: {"id":123,
func lineID(line []byte) (uint64, bool) {
	rest, ok := bytes.CutPrefix(line, []byte(`{"id":`))
	if !ok {
		return 0, false
	}
	end := bytes.IndexByte(rest, ',')
	if end < 1 || end > 20 {
		return 0, false
	}
	id, err := strconv.ParseUint(string(rest[:end]), 10, 64)
	return id, err == nil
}

// backwards gives fn each line of a file, the last one first, until fn returns
// false. A line is only valid during the call.
func backwards(path string, fn func(line []byte) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	at, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	const block = 1 << 20
	var buf, rest []byte // rest: the start of a line whose beginning is further back
	for at > 0 {
		n := min(at, block)
		at -= n
		if need := int(n) + len(rest); cap(buf) < need {
			buf = make([]byte, need+block/4)
		}
		buf = buf[:int(n)+len(rest)]
		copy(buf[n:], rest)
		if _, err := io.ReadFull(io.NewSectionReader(f, at, n), buf[:n]); err != nil {
			return err
		}
		end := len(buf)
		for {
			i := bytes.LastIndexByte(buf[:end], '\n')
			if i < 0 {
				break
			}
			if line := bytes.TrimRightFunc(buf[i+1:end], unicode.IsSpace); len(line) > 0 && !fn(line) {
				return nil
			}
			end = i
		}
		rest = append(rest[:0], buf[:end]...)
	}
	if line := bytes.TrimRightFunc(rest, unicode.IsSpace); len(line) > 0 {
		fn(line)
	}
	return nil
}

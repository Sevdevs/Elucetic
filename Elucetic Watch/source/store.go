package main

// Events are kept as one JSON line each, in a file per day, and the newest also
// in memory. Old days are deleted by age and by total size. Searching the files
// is in search.go.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"
)

const (
	ringMax  = 60000
	dayMaxMB = 1024 // one day may not fill the disk, whatever a device sends
)

type Store struct {
	mu      sync.Mutex
	dir     string
	ring    []Event // oldest first
	all     bool    // the ring holds everything there is
	day     string
	f       *os.File
	w       *bufio.Writer
	size    int64
	next    uint64
	Skipped int              // events not written because the day's file was full
	used    map[string]int64 // what each device wrote today
	err     error
}

var reDay = regexp.MustCompile(`^events-(\d{4}-\d\d-\d\d)\.jsonl$`)

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, all: true}
	// The newest events, read from the end of the newest file back.
	files := s.files()
	for i := 0; i < len(files) && s.all; i++ {
		_ = backwards(filepath.Join(dir, files[i]), func(line []byte) bool {
			if len(s.ring) >= ringMax {
				s.all = false
				return false
			}
			var e Event
			if json.Unmarshal(line, &e) == nil && e.ID > 0 { // a line cut off by a power cut is skipped
				s.ring = append(s.ring, e)
			}
			return true
		})
	}
	slices.Reverse(s.ring)
	s.next = uint64(time.Now().UnixMicro()) // rises across restarts, even after old days are deleted
	if n := len(s.ring); n > 0 && s.ring[n-1].ID >= s.next {
		s.next = s.ring[n-1].ID + 1
	}
	return s, nil
}

func (s *Store) trim() {
	if len(s.ring) > ringMax+ringMax/10 {
		s.ring = append([]Event(nil), s.ring[len(s.ring)-ringMax:]...)
		s.all = false
	}
}

// files lists the day files, newest first.
func (s *Store) files() []string {
	var out []string
	es, _ := os.ReadDir(s.dir)
	for _, e := range es {
		if reDay.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// room: may this device write more today? Never more than what is left for all the others
// together. However much one device sends, or a hundred, there is always room for the rest:
// filling the day's file is not a way to keep something else out of it. The first 8 MB of a
// device always fit.
func (s *Store) room(dev string) bool {
	return s.used[dev] < 8<<20 || s.size <= dayMaxMB<<20 && s.used[dev] <= dayMaxMB<<20-s.size
}

// Add numbers the event and keeps it. It says no when the event is only in memory, because
// its device sent too much today. Demo events are never written to disk.
func (s *Store) Add(e *Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.ID = s.next
	s.next++
	s.ring = append(s.ring, *e)
	s.trim()
	if e.Dev == demoID {
		return true
	}
	if day := time.Now().Format("2006-01-02"); day != s.day {
		s.closeFile()
		f, err := os.OpenFile(filepath.Join(s.dir, "events-"+day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			s.err = err
			return true
		}
		s.used = map[string]int64{}
		st, _ := f.Stat()
		s.day, s.f, s.w, s.size = day, f, bufio.NewWriterSize(f, 64<<10), st.Size()
	}
	if !s.room(e.Dev) {
		s.Skipped++
		return false
	}
	b, _ := json.Marshal(e)
	n, err := s.w.Write(append(b, '\n'))
	s.size += int64(n)
	s.used[e.Dev] += int64(n)
	s.err = err
	return true
}

func (s *Store) closeFile() {
	if s.f != nil {
		_ = s.w.Flush()
		_ = s.f.Close()
		s.f, s.day = nil, ""
	}
}

func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		if err := s.w.Flush(); err != nil {
			s.err = err
		}
	}
	return s.err
}

// Tidy deletes days older than the limit, then the oldest until the rest fits.
func (s *Store) Tidy(days int, maxMB int64) (usedMB int64) {
	s.mu.Lock()
	today := time.Now().Format("2006-01-02")
	oldest := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	var used int64
	for _, n := range s.files() {
		d := reDay.FindStringSubmatch(n)[1]
		p := filepath.Join(s.dir, n)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if d != today && (d < oldest || used+st.Size() > maxMB<<20) {
			_ = os.Remove(p)
			continue
		}
		used += st.Size()
	}
	cut := time.Now().AddDate(0, 0, -days)
	i := 0
	for i < len(s.ring) && s.ring[i].T.Before(cut) {
		i++
	}
	s.ring = s.ring[i:] // searches that are still reading the old part keep their own view of it
	s.mu.Unlock()
	return used >> 20
}

// Recent returns what is in memory since a time, oldest first.
func (s *Store) Recent(since time.Time) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for _, e := range s.ring {
		if e.T.After(since) {
			out = append(out, e)
		}
	}
	return out
}

func (s *Store) Forget(dev string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.ring[:0:0]
	for _, e := range s.ring {
		if e.Dev != dev {
			keep = append(keep, e)
		}
	}
	s.ring = keep
}

// Hours counts events in each of the last 24 hours, the current hour last.
func (s *Store) Hours(now time.Time) [24]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var h [24]int
	end := now.Truncate(time.Hour).Add(time.Hour)
	for i := len(s.ring) - 1; i >= 0; i-- {
		if n := int(end.Sub(s.ring[i].T) / time.Hour); n >= 0 && n < 24 {
			h[23-n]++
		}
	}
	return h
}

// writeFile replaces a file in one step, so a power cut never leaves half of it.
func writeFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeBytes(path, b)
}

func writeBytes(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

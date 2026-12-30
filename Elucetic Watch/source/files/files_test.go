package files

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, p, s string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func acts(cs []Change) string {
	var s []string
	for _, c := range cs {
		s = append(s, filepath.Base(c.Path)+" "+c.Act)
	}
	return strings.Join(s, ", ")
}

func TestLook(t *testing.T) {
	d := t.TempDir()
	put(t, d+"/a.txt", "one")
	put(t, d+"/sub/b.txt", "two")
	now := time.Now()
	look := func(m Memory, want string) Memory {
		t.Helper()
		now = now.Add(time.Minute)
		m, out, _ := Look([]string{d}, m, now)
		if acts(out) != want {
			t.Errorf("got %q, want %q", acts(out), want)
		}
		return m
	}
	m := look(Memory{}, "") // the starting point
	m = look(m, "")
	put(t, d+"/a.txt", "ONE!")
	put(t, d+"/sub/c.txt", "new")
	_ = os.Remove(d + "/sub/b.txt")
	m = look(m, "a.txt changed, b.txt deleted, c.txt added")
	// Touched but the same inside: no news.
	_ = os.Chtimes(d+"/a.txt", now, now.Add(time.Hour))
	m = look(m, "")
	// Changed, with the old size and date put back: found at the hourly full look.
	st, _ := os.Stat(d + "/a.txt")
	put(t, d+"/a.txt", "TWO!")
	_ = os.Chtimes(d+"/a.txt", st.ModTime(), st.ModTime())
	m = look(m, "")
	now = now.Add(time.Hour)
	m = look(m, "a.txt changed")
	// The folder is gone for a while: that isn't a thousand deleted files.
	_ = os.Rename(d, d+"x")
	m = look(m, "")
	_ = os.Rename(d+"x", d)
	look(m, "")
}

func TestManyAtOnce(t *testing.T) {
	d := t.TempDir()
	for i := range 200 {
		put(t, fmt.Sprintf("%s/%d.docx", d, i), "x")
	}
	m, _, _ := Look([]string{d}, Memory{}, time.Now())
	for i := range 200 {
		_ = os.Remove(fmt.Sprintf("%s/%d.docx", d, i))
		put(t, fmt.Sprintf("%s/%d.docx.locked", d, i), "y")
	}
	_, out, _ := Look([]string{d}, m, time.Now())
	if len(out) != 1 || out[0].Act != Many || out[0].N != 200 || !strings.Contains(out[0].Msg, ".locked") {
		t.Errorf("%+v", out)
	}
}

func TestUnreadableIsNotDeleted(t *testing.T) {
	old := map[string]string{"HKCU\\a": "1", "HKLM\\b": "2"}
	out := Diff(old, map[string]string{}, func(p string) bool { return strings.HasPrefix(p, "HKCU") })
	if len(out) != 1 || out[0].Path != "HKLM\\b" {
		t.Error(out)
	}
	if os.Getuid() == 0 {
		return // root can read everything
	}
	d := t.TempDir()
	put(t, d+"/s/a", "1")
	m, _, _ := Look([]string{d}, Memory{}, time.Now())
	_ = os.Chmod(d+"/s", 0)
	defer os.Chmod(d+"/s", 0o755)
	if _, out, notes := Look([]string{d}, m, time.Now()); len(out) != 0 || notes[d] == "" {
		t.Error(out, notes)
	}
}

func TestLimit(t *testing.T) {
	d := t.TempDir()
	for i := range 30 {
		put(t, fmt.Sprintf("%s/%d", d, i), "x")
	}
	left := 10
	seen, note, err := walk(d, nil, true, &left, nil)
	if len(seen) != 10 || note == "" || err != nil {
		t.Error(len(seen), note, err)
	}
}

func TestClean(t *testing.T) {
	if l, err := Clean([]string{" /a/b ", "", "/c/"}); err != nil || strings.Join(l, " ") != "/a/b /c" {
		t.Error(l, err)
	}
	for _, bad := range [][]string{{"a"}, {"/a", "/a/b"}, {"/a/b", "/a"}, {"/a", "/A"}} {
		if l, err := Clean(bad); err == nil {
			t.Error(bad, l)
		}
	}
	var many []string
	for i := range 21 {
		many = append(many, fmt.Sprint("/x", i))
	}
	if _, err := Clean(many); err == nil {
		t.Error("too many")
	}
}

// Looking every few seconds must not split what is one attack into small pieces.
func TestSlowRansomware(t *testing.T) {
	d, now := t.TempDir(), time.Now()
	for i := range 200 {
		put(t, fmt.Sprintf("%s/%d.docx", d, i), "x")
	}
	m, _, _ := Look([]string{d}, Memory{}, now)
	var one, many, most, named int
	for k := range 60 { // three files every five seconds, for five minutes
		now = now.Add(5 * time.Second)
		for i := k * 3; i < k*3+3; i++ {
			_ = os.Remove(fmt.Sprintf("%s/%d.docx", d, i))
			put(t, fmt.Sprintf("%s/%d.docx.locked", d, i), "y")
		}
		var out []Change
		m, out, _ = Look([]string{d}, m, now)
		for _, c := range out {
			if c.Act == Many {
				many++
				most = max(most, c.N)
				if strings.Contains(c.Msg, ".locked") {
					named++
				}
			} else {
				one++
			}
		}
	}
	if one > tell || many < 4 || many > 15 || most < 25 || named == 0 {
		t.Errorf("%d by themselves, %d as one, %d in the largest, %d with the ending", one, many, most, named)
	}
	for range 14 { // and nothing stays behind
		now = now.Add(5 * time.Second)
		m, _, _ = Look([]string{d}, m, now)
	}
	if len(m.Held) != 0 || len(m.burst) != 0 {
		t.Error("something was never told", m.Held)
	}
}

// Nothing that is held back is lost when Watch stops at that moment.
func TestHeldIsKept(t *testing.T) {
	d, now := t.TempDir(), time.Now()
	m, _, _ := Look([]string{d}, Memory{}, now)
	for i := range 30 {
		put(t, fmt.Sprintf("%s/a%d", d, i), "x")
	}
	m, _, _ = Look([]string{d}, m, now.Add(5*time.Second))
	put(t, d+"/late", "x")
	was := m
	m, out, _ := Look([]string{d}, m, now.Add(10*time.Second))
	if len(out) != 0 || len(m.Held[d]) != 1 || m.Same(was) {
		t.Fatal(out, m.Held)
	}
	b, _ := json.Marshal(m)
	var again Memory
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
	_, out, _ = Look([]string{d}, again, now.Add(15*time.Second))
	if len(out) != 1 || out[0].Path != filepath.Join(d, "late") {
		t.Error(out)
	}
}

// A file that is written all the time is told once a minute, and its last state isn't missed.
func TestBusyFile(t *testing.T) {
	d, now, n := t.TempDir(), time.Now(), 0
	put(t, d+"/log", "0")
	m, _, _ := Look([]string{d}, Memory{}, now)
	for i := range 48 { // four minutes
		now = now.Add(5 * time.Second)
		if i < 24 {
			put(t, d+"/log", fmt.Sprint(i+100))
		}
		var out []Change
		m, out, _ = Look([]string{d}, m, now)
		n += len(out)
	}
	b, _ := os.ReadFile(d + "/log")
	if s, _ := sum(d + "/log"); n < 2 || n > 4 || m.Roots[d]["log"].Sum != s {
		t.Errorf("told %d times; the last is %s", n, b)
	}
}

func TestPace(t *testing.T) {
	for took, want := range map[time.Duration]time.Duration{time.Millisecond: 5 * time.Second, 400 * time.Millisecond: 20 * time.Second, 5 * time.Second: time.Minute} {
		if got := Pace(took); got != want {
			t.Error(took, got)
		}
	}
}

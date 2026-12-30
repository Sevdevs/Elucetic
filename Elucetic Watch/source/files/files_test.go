package files

import (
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
	seen, note, err := walk(d, nil, true, &left)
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

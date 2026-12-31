// Package files notices files that are added, changed or deleted in folders a person
// chose, and tells changes in any list of names and values. Watch uses it for this PC
// and the agent for other computers. It only reads.
package files

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	Added   = "added"
	Changed = "changed"
	Deleted = "deleted"
	Many    = "many" // too many at once to name each
)

// Change is one thing that is different from the last look.
type Change struct {
	Path string
	Act  string
	New  string // for a setting: what it says now
	Old  string // and what it said
	N    int    // for Many: how many files
	Msg  string // for Many: which kinds and an example
	Sum  string // the first half of the SHA-256 of an added or changed file
}

// Diff compares two lists of names and values. What skip names couldn't be read this
// time: nothing is known about it, so it is neither changed nor gone.
func Diff(old, now map[string]string, skip func(string) bool) (out []Change) {
	for p, v := range now {
		if o, ok := old[p]; !ok {
			out = append(out, Change{Path: p, Act: Added, New: v})
		} else if o != v {
			out = append(out, Change{Path: p, Act: Changed, New: v, Old: o})
		}
	}
	for p, v := range old {
		if _, ok := now[p]; !ok && !skip(p) {
			out = append(out, Change{Path: p, Act: Deleted, Old: v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return
}

const (
	MaxRoots = 20
	maxFiles = 20000    // in all the folders together
	maxHash  = 64 << 20 // of larger files only the size and date are compared
	tell     = 25       // more changes in a minute than this become one
	lately   = time.Minute
)

// Pace is how long to wait before the next look: seconds for a small folder, up to a
// minute for one that takes long, so that watching stays a small part of the work.
func Pace(took time.Duration) time.Duration { return min(max(50*took, 5*time.Second), time.Minute) }

type Entry struct {
	Size int64  `json:"s"`
	Mod  int64  `json:"m"`
	Sum  string `json:"h,omitempty"`
}

// Memory is what the folders looked like the last time.
type Memory struct {
	Roots map[string]map[string]Entry `json:"roots"`          // folder, then the path under it
	Full  time.Time                   `json:"full"`           // when every file was last read whole
	Held  map[string][]Change         `json:"held,omitempty"` // seen, and not told yet, because very much is changing

	told  map[string]time.Time // a file that keeps changing is told once a minute
	burst map[string]*burst
}

// burst is what changed in a folder in the last minute.
type burst struct {
	at   []time.Time
	what []Change
	told time.Time // when it was last told as one; zero: it isn't that much
}

// Look goes through the folders. The first look at a folder is the starting point.
// notes says, for a folder that can't be watched as it should, why.
func Look(roots []string, old Memory, now time.Time) (m Memory, out []Change, notes map[string]string) {
	m = Memory{Roots: map[string]map[string]Entry{}, Full: old.Full, Held: map[string][]Change{}, told: map[string]time.Time{}, burst: map[string]*burst{}}
	full := now.Sub(old.Full) >= time.Hour // a changed file can be given its old date and size back
	if full {
		m.Full = now
	}
	for p, t := range old.told {
		if now.Sub(t) < lately {
			m.told[p] = t
		}
	}
	notes = map[string]string{}
	left := maxFiles
	for _, r := range roots {
		before, known := old.Roots[r]
		seen, note, err := walk(r, before, full, &left, m.told)
		if note != "" {
			notes[r] = note
		}
		if err != nil { // a stick that was pulled out, a network that is gone: keep what is known
			if known {
				m.Roots[r] = before
			}
			if len(old.Held[r]) > 0 {
				m.Held[r] = old.Held[r]
			}
			continue
		}
		m.Roots[r] = seen
		if known {
			cs := compare(r, before, seen, note != "")
			for _, c := range cs {
				m.told[c.Path] = now
			}
			out = append(out, m.say(r, old, cs, now)...)
		}
	}
	return
}

// say decides what is told of the changes in a folder: each by itself, or, when it is
// very many in a minute, all of that minute as one.
func (m *Memory) say(root string, old Memory, cs []Change, now time.Time) []Change {
	b := &burst{}
	if o := old.burst[root]; o != nil {
		b.told = o.told
		for i, t := range o.at {
			if now.Sub(t) < lately {
				b.at, b.what = append(b.at, t), append(b.what, o.what[i])
			}
		}
	}
	for _, c := range cs {
		b.at, b.what = append(b.at, now), append(b.what, c)
	}
	held := append(slices.Clone(old.Held[root]), cs...)
	if len(b.at) > 0 {
		m.burst[root] = b
	}
	switch {
	case len(b.what) <= tell && len(held) <= tell:
		b.told = time.Time{}
		return held
	case len(held) == 0:
	case len(b.what) <= tell: // after a restart
		b.told = now
		return []Change{asOne(root, held)}
	case b.told.IsZero() || len(held) > tell || now.Sub(b.told) >= lately:
		b.told = now
		return []Change{asOne(root, b.what)}
	default:
		m.Held[root] = held
	}
	return nil
}

// Same says whether nothing needs to be written down again.
func (m Memory) Same(o Memory) bool {
	return m.Full.Equal(o.Full) && maps.EqualFunc(m.Held, o.Held, func(a, b []Change) bool { return slices.Equal(a, b) }) && maps.EqualFunc(m.Roots, o.Roots, func(a, b map[string]Entry) bool { return maps.Equal(a, b) })
}

var errFull = errors.New("full")

func walk(root string, before map[string]Entry, full bool, left *int, told map[string]time.Time) (seen map[string]Entry, note string, err error) {
	if st, e := os.Stat(root); e != nil || !st.IsDir() {
		return nil, "This folder can't be found or opened now", errors.Join(e, errors.New("no folder"))
	}
	seen = map[string]Entry{}
	unread := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		rel, _ := filepath.Rel(root, p)
		if e != nil {
			if p == root {
				return e
			}
			unread++
			under := rel + string(filepath.Separator)
			for k, v := range before { // not readable now: not gone
				if k == rel || strings.HasPrefix(k, under) {
					seen[k] = v
				}
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if *left <= 0 {
			return errFull
		}
		*left--
		st, e := d.Info()
		if e != nil {
			return nil // it was deleted just now
		}
		x, was := before[rel]
		if was && !full && x.Size == st.Size() && x.Mod == st.ModTime().UnixNano() {
			seen[rel] = x
			return nil
		}
		if _, just := told[p]; was && just { // it was told less than a minute ago: later
			seen[rel] = x
			return nil
		}
		n := Entry{Size: st.Size(), Mod: st.ModTime().UnixNano()}
		if n.Size <= maxHash {
			if n.Sum, e = sum(p); e != nil {
				if errors.Is(e, fs.ErrNotExist) {
					return nil
				}
				unread++
				if was { // in use by a program: look again next time
					seen[rel] = x
				}
				return nil
			}
		}
		seen[rel] = n
		return nil
	})
	switch {
	case errors.Is(err, errFull):
		return seen, fmt.Sprintf("Only the first %d files of all folders together are watched", maxFiles), nil
	case err != nil:
		return nil, "This folder can't be opened", err
	case unread > 0:
		note = fmt.Sprintf("%d files or folders in it can't be read", unread)
	}
	return
}

func sum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHash+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)[:16]), nil
}

// compare: part is set when not everything could be seen.
func compare(root string, before, seen map[string]Entry, part bool) (out []Change) {
	add := func(rel, act string) {
		out = append(out, Change{Path: filepath.Join(root, rel), Act: act, Sum: seen[rel].Sum})
	}
	for p, n := range seen {
		o, ok := before[p]
		switch {
		case !ok:
			if !part {
				add(p, Added)
			}
		case n.Sum != o.Sum || n.Size != o.Size || n.Sum == "" && n.Mod != o.Mod:
			add(p, Changed)
		}
	}
	for p := range before {
		if _, ok := seen[p]; !ok && !part {
			add(p, Deleted)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return
}

func asOne(root string, out []Change) Change {
	n, exts := map[string]int{}, map[string]int{}
	for _, c := range out {
		n[c.Act]++
		if c.Act == Added {
			exts[strings.ToLower(filepath.Ext(c.Path))]++
		}
	}
	msg := fmt.Sprintf("%d files changed within a minute in %s: %d changed, %d deleted, %d added", len(out), root, n[Changed], n[Deleted], n[Added])
	for e, c := range exts { // ransomware gives every file the same new ending
		if e != "" && c*2 > len(out)/2 && c > tell {
			msg += fmt.Sprintf(". %d of the new ones end in %s", c, e)
		}
	}
	return Change{Path: root, Act: Many, N: n[Changed] + n[Deleted], Msg: msg + ". One of them: " + out[0].Path}
}

// Clean checks a list of folders a person typed.
func Clean(l []string) (out []string, err error) {
	for _, p := range l {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("%s isn't a whole path, such as %s", p, map[bool]string{true: `D:\Work`, false: "/srv/work"}[os.PathSeparator == '\\'])
		}
		p = filepath.Clean(p)
		for _, o := range out {
			if strings.EqualFold(o, p) || inside(o, p) || inside(p, o) {
				return nil, fmt.Errorf("%s and %s are partly the same folder: keep one", o, p)
			}
		}
		out = append(out, p)
	}
	if len(out) > MaxRoots {
		return nil, fmt.Errorf("%d folders at most", MaxRoots)
	}
	slices.Sort(out)
	return
}

func inside(a, b string) bool {
	return strings.HasPrefix(strings.ToLower(b), strings.TrimSuffix(strings.ToLower(a), string(filepath.Separator))+string(filepath.Separator))
}

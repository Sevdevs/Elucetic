package main

// Known weaknesses (CVEs) in the software on each device. Package weak has the
// list and does the comparing; here it is kept up to date and turned into rows for
// the page, events for the rules and a table for the search.

import (
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"elucetic-watch/linuxweak"
	"elucetic-watch/weak"
)

//go:embed weak/list.gz weak/list.json linuxweak/list.gz linuxweak/list.json
var shipped embed.FS

const (
	nvdFeed   = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
	firstYear = 2002
)

// weakList says how old the list is. The list itself is only in memory while it is used.
type weakList struct {
	At    time.Time `json:"at"`    // when it was last complete
	Count int       `json:"count"` // weaknesses in it
}

type weaknesses struct {
	mu   sync.Mutex // guards the fields below
	info weakList
	rows map[string][]weakRow
	busy string // what is going on now, for the page
	err  string

	work sync.Mutex // one at a time: comparing or downloading
	feed string     // where the database is; the tests have their own
	rest time.Duration
}

// weakRow is one program on one device.
type weakRow struct {
	Name    string     `json:"name"` // as the device shows it
	Prog    string     `json:"prog"`
	Version string     `json:"version"`
	Fix     string     `json:"fix"`    // update to this
	Closes  int        `json:"closes"` // how many that closes
	Total   int        `json:"total"`
	Used    int        `json:"used"` // of them, how many attackers use
	Worst   float64    `json:"worst"`
	Holes   []weakHole `json:"holes"`
	Accept  string     `json:"accept,omitempty"`
}

type weakHole struct {
	ID    string  `json:"id"`
	Score float64 `json:"score"`
	Used  bool    `json:"used"`
	Text  string  `json:"text"`
	Fixed string  `json:"fixed"`
}

type weakDevice struct {
	Dev       string    `json:"dev"`
	At        time.Time `json:"at"`
	OS        string    `json:"os"`
	Rows      []weakRow `json:"rows"`
	Checked   int       `json:"checked"`
	Unchecked []string  `json:"unchecked"`
	Note      string    `json:"note,omitempty"`
}

func (h *Hub) weakFile() string { return filepath.Join(h.dir, "weaknesses.gz") }

// loadList reads the newest list: the downloaded one, or the one that came with Watch.
func (h *Hub) loadList() (weak.List, weakList, error) {
	var info, own weakList
	b, _ := shipped.ReadFile("weak/list.json")
	_ = json.Unmarshal(b, &info)
	if b, err := os.ReadFile(h.weakFile() + ".json"); err == nil && json.Unmarshal(b, &own) == nil && own.At.After(info.At) {
		if f, err := os.Open(h.weakFile()); err == nil {
			defer f.Close()
			if l, err := weak.Load(f); err == nil && len(l) > 0 {
				return l, own, nil
			}
		}
	}
	f, err := shipped.Open("weak/list.gz")
	if err != nil {
		return nil, info, err
	}
	defer f.Close()
	l, err := weak.Load(f)
	return l, info, err
}

// ---- comparing -------------------------------------------------------------------

func branch(v string) string {
	p := strings.SplitN(v, ".", 3)
	if len(p) < 2 {
		return v
	}
	return p[0] + "." + p[1]
}

// weakRows compares the software of a device with the list.
func weakRows(l weak.List, f *Facts) (rows []weakRow, checked int, not []string) {
	seen := map[string]bool{}
	one := func(shown, prog, version string) {
		m := l.Match(prog, version)
		if len(m) == 0 {
			return
		}
		r := weakRow{Name: shown, Prog: prog, Version: version, Total: len(m)}
		// The newest version of the same line (3.12.x), or of any when that has none.
		best, any := "", ""
		for _, x := range m {
			if x.Used {
				r.Used++
			}
			r.Worst = max(r.Worst, x.Score)
			r.Holes = append(r.Holes, weakHole{x.ID, x.Score, x.Used, x.Text, x.Fixed})
			if x.Fixed == "" {
				continue
			}
			if weak.Compare(x.Fixed, any) > 0 {
				any = x.Fixed
			}
			if branch(x.Fixed) == branch(version) && weak.Compare(x.Fixed, best) > 0 {
				best = x.Fixed
			}
		}
		if r.Fix = best; r.Fix == "" {
			r.Fix = any
		}
		for _, x := range m {
			if r.Fix != "" && (x.Fixed != "" && weak.Compare(x.Fixed, r.Fix) <= 0 || x.Last != "" && weak.Compare(x.Last, r.Fix) < 0) {
				r.Closes++
			}
		}
		rows = append(rows, r)
	}
	if b := f.Values["build"]; f.OS == "windows" && b != "" {
		checked++
		name := f.Values["edition"]
		if name == "" {
			name = "Windows"
		}
		one(name, "Windows", b)
	}
	for _, s := range f.Software {
		if seen[s.Name+"|"+s.Version] {
			continue
		}
		seen[s.Name+"|"+s.Version] = true
		prog, version, ok := weak.Lookup(s.Name, s.Version)
		if !ok || len(l[prog]) == 0 {
			not = append(not, strings.TrimSpace(s.Name+" "+s.Version))
			continue
		}
		checked++
		one(s.Name, prog, version)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if (a.Used > 0) != (b.Used > 0) {
			return a.Used > 0
		}
		if a.Worst != b.Worst {
			return a.Worst > b.Worst
		}
		return a.Total > b.Total
	})
	return
}

// serious weaknesses raise an alert: attackers use it, or it is rated critical.
func (x weakHole) serious() bool { return x.Used || x.Score >= 9 }

// Assess compares devices with the list: the one given, or all.
func (h *Hub) Assess(only string) error {
	h.weak.work.Lock()
	defer h.weak.work.Unlock()
	h.mu.Lock()
	recs := map[string]*record{}
	for id, r := range h.facts {
		if h.devs[id] != nil && (only == "" || id == only) {
			recs[id] = r
		}
	}
	h.mu.Unlock()
	l, info, err := h.loadList()
	if err != nil {
		return err
	}
	out := map[string][]weakRow{}
	var lin linuxweak.Linux
	for id, r := range recs {
		var rows []weakRow
		if r.Facts.OS == "linux" {
			if lin == nil {
				if lin, err = h.loadLinux(); err != nil {
					return err
				}
			}
			rows, _ = linuxRows(lin, l.Used(), &r.Facts)
		} else {
			rows, _, _ = weakRows(l, &r.Facts)
		}
		out[id] = rows
		h.weakNews(id, rows)
	}
	h.weak.mu.Lock()
	h.weak.info = info
	if h.weak.rows == nil || only == "" {
		h.weak.rows = map[string][]weakRow{}
	}
	for id, rows := range out {
		h.weak.rows[id] = rows
	}
	h.weak.mu.Unlock()
	return nil
}

// weakNews tells the rules about serious weaknesses that weren't there last time.
func (h *Hub) weakNews(id string, rows []weakRow) {
	now, told := time.Now(), map[string]bool{}
	p := filepath.Join(h.dir, "facts", id+".weak")
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &told)
	}
	next := map[string]bool{}
	var evs []Event
	for _, r := range rows {
		used, critical := 0, 0
		for _, x := range r.Holes {
			if !x.serious() {
				continue
			}
			k := r.Prog + "|" + x.ID
			next[k] = true
			if told[k] {
				continue
			}
			if x.Used {
				used++
			} else {
				critical++
			}
		}
		if used+critical == 0 {
			continue
		}
		var what []string
		if used > 0 {
			what = append(what, fmt.Sprintf("%d that attackers use", used))
		}
		if critical > 0 {
			what = append(what, fmt.Sprintf("%d rated critical", critical))
		}
		msg := fmt.Sprintf("%s %s has known weaknesses: %s", r.Prog, r.Version, strings.Join(what, " and "))
		sev := "medium"
		if used > 0 {
			sev = "high"
		}
		evs = append(evs, Event{T: now, Src: "Checks", Kind: kWeak, Msg: clean(msg, maxMsg), F: map[string]string{"software": r.Prog, "version": r.Version, "fix": r.Fix, "how": sev, "cve": r.Holes[0].ID}})
	}
	if len(evs) > 0 {
		h.Ingest(id, evs)
	}
	h.mu.Lock()
	gone := h.devs[id] == nil
	h.mu.Unlock()
	if !gone {
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		_ = writeFile(p, next)
	}
}

// Weak is what the page shows.
func (h *Hub) Weak() map[string]any {
	h.weak.mu.Lock()
	defer h.weak.mu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	ds, lists := []weakDevice{}, h.linuxInfo()
	for id, r := range h.facts {
		if h.devs[id] == nil {
			continue
		}
		d := weakDevice{Dev: id, At: r.At, OS: r.Facts.OS, Rows: []weakRow{}, Unchecked: []string{}}
		if d.OS != "windows" {
			d.Note = linuxNote(&r.Facts)
		}
		if d.OS == "linux" && d.Note == "" && !lists.has(&r.Facts) {
			d.Note = "The list for this kind of Linux isn't here yet, so nothing was compared. Watch fetches it by itself within ten minutes, or choose Update now."
		}
		if r.Facts.OS == "windows" && r.Facts.Values["build"] == "" {
			d.Note = "Windows itself isn't compared: this device didn't say which update it has. Install its agent again."
		} else if d.OS == "windows" {
			d.Checked++
		}
		if d.OS == "linux" && d.Note == "" {
			d.Checked = len(r.Facts.Software)
		}
		for _, s := range r.Facts.Software {
			if d.OS == "linux" {
				break
			}
			if _, _, ok := weak.Lookup(s.Name, s.Version); ok && d.OS == "windows" {
				d.Checked++
			} else {
				d.Unchecked = append(d.Unchecked, strings.TrimSpace(s.Name+" "+s.Version))
			}
		}
		for _, x := range h.weak.rows[id] {
			if a := h.accepted(id, "weak:"+x.Name); a != nil {
				x.Accept = a.Who + ": " + a.Why
			}
			if len(x.Holes) > 100 { // the page asks for the rest
				x.Holes = x.Holes[:100]
			}
			d.Rows = append(d.Rows, x)
		}
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool {
		if (ds[i].Dev == localID) != (ds[j].Dev == localID) {
			return ds[i].Dev == localID
		}
		return strings.ToLower(h.devs[ds[i].Dev].Name) < strings.ToLower(h.devs[ds[j].Dev].Name)
	})
	return map[string]any{"devices": ds, "list": h.weak.info, "busy": h.weak.busy, "error": h.weak.err, "auto": !h.set.WeakOff, "linux": lists}
}

// ---- keeping the list up to date -------------------------------------------------

func (w *weaknesses) say(busy, err string) {
	w.mu.Lock()
	w.busy, w.err = busy, err
	w.mu.Unlock()
}

var feedClient = &http.Client{Timeout: 30 * time.Minute}

func (w *weaknesses) get(url string) (*http.Response, error) {
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "Elucetic Watch "+version)
	res, err := feedClient.Do(r)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("nvd.nist.gov answered %s", res.Status)
	}
	return res, nil
}

var reFeedSum = regexp.MustCompile(`(?i)sha256:([0-9a-f]{64})`)

// feedPart downloads one part of the database ("2026", "modified") and checks it is whole.
// Nothing about this PC goes along: it is the same file for everybody.
func (w *weaknesses) feedPart(name string, add func(weak.Hole), gone func(string)) error {
	m, err := w.get(w.feed + name + ".meta")
	if err != nil {
		return err
	}
	meta, err := io.ReadAll(io.LimitReader(m.Body, 4<<10))
	m.Body.Close()
	sum := reFeedSum.FindSubmatch(meta)
	if err != nil || sum == nil {
		return errors.New("the database's checksum is missing")
	}
	res, err := w.get(w.feed + name + ".json.gz")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	z, err := gzip.NewReader(res.Body)
	if err != nil {
		return err
	}
	// Kept apart until the checksum has been seen to match.
	var holes []weak.Hole
	var out []string
	s := sha256.New()
	in := io.TeeReader(io.LimitReader(z, 8<<30), s)
	if _, err := weak.Read(in, func(h weak.Hole) { holes = append(holes, h) }, func(id string) { out = append(out, id) }); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, in); err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(s.Sum(nil)), string(sum[1])) {
		return errors.New("the download is damaged")
	}
	if gone != nil {
		for _, id := range out {
			gone(id)
		}
		for _, h := range holes {
			gone(h.ID)
		}
	}
	for _, h := range holes {
		add(h)
	}
	return nil
}

// UpdateList fetches what changed in the last eight days, or everything when the list is older.
func (h *Hub) UpdateList() (err error) {
	w := &h.weak
	if !w.work.TryLock() {
		return errors.New("it is already busy")
	}
	linuxErr := ""
	defer func() {
		w.work.Unlock()
		if err != nil {
			w.say("", "The list could not be updated: "+err.Error()+". The old one is still used.")
			return
		}
		if e := h.updateLinux(); e != nil {
			linuxErr = "The list for Linux could not be updated: " + e.Error() + ". The old one is still used."
		}
		w.say("Comparing", "")
		e := h.Assess("")
		w.say("", linuxErr)
		if e != nil {
			w.say("", e.Error())
		}
	}()
	w.say("Downloading", "")
	began := time.Now()
	old, info, err := h.loadList()
	if err != nil {
		return err
	}
	l := weak.List{}
	add := func(x weak.Hole) { l[x.Prog] = append(l[x.Prog], x) }
	if time.Since(info.At) < 7*24*time.Hour {
		ids := map[string]bool{}
		var fresh []weak.Hole
		if err := w.feedPart("modified", func(x weak.Hole) { fresh = append(fresh, x) }, func(id string) { ids[id] = true }); err != nil {
			return err
		}
		for _, holes := range old {
			for _, x := range holes {
				if !ids[x.ID] {
					add(x)
				}
			}
		}
		for _, x := range fresh {
			add(x)
		}
	} else {
		for y := firstYear; y <= began.UTC().Year(); y++ {
			w.say(fmt.Sprintf("Downloading %d of %d", y-firstYear+1, began.UTC().Year()-firstYear+1), "")
			if err := w.feedPart(fmt.Sprint(y), add, nil); err != nil {
				return fmt.Errorf("%d: %w", y, err)
			}
			time.Sleep(w.rest) // NVD asks for some rest in between
		}
	}
	n, was := 0, 0
	for _, x := range l {
		n += len(x)
	}
	for _, x := range old {
		was += len(x)
	}
	if n < was*8/10 { // weaknesses don't disappear
		return fmt.Errorf("the new list has only %d weaknesses, the old one %d", n, was)
	}
	f, err := os.CreateTemp(h.dir, ".weak-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = l.Write(f)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), h.weakFile())
	}
	if err == nil {
		err = writeFile(h.weakFile()+".json", weakList{At: began, Count: n})
	}
	return err
}

// weakLoop compares at the start, and gets the list once a day.
func (h *Hub) weakLoop() {
	if _, info, err := h.loadList(); err == nil {
		h.weak.mu.Lock()
		h.weak.info = info
		h.weak.mu.Unlock()
	}
	time.Sleep(20 * time.Second) // after the first look at this PC
	if err := h.Assess(""); err != nil {
		h.weak.say("", err.Error())
	}
	time.Sleep(time.Minute)
	for n, bad := 0, 0; ; n++ {
		h.mu.Lock()
		off := h.set.WeakOff
		h.mu.Unlock()
		if bad = max(0, bad-1); !off && bad == 0 && !h.getMissing() {
			bad = 12 // again in two hours
		}
		if n%12 != 0 {
			time.Sleep(10 * time.Minute)
			continue
		}
		h.weak.mu.Lock()
		at := h.weak.info.At
		h.weak.mu.Unlock()
		if !off && time.Since(at) > 23*time.Hour {
			_ = h.UpdateList() // what went wrong is on the page; it tries again later
		}
		time.Sleep(10 * time.Minute)
	}
}

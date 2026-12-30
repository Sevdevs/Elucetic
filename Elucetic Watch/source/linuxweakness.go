package main

// Known weaknesses in Linux packages, from the makers of the distribution. Package
// linuxweak has the list; here it is compared and kept up to date.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"elucetic-watch/linuxweak"
)

// Where the lists are; the tests have their own.
var (
	ubuntuNotices = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/"
	debianTracker = "https://security-tracker.debian.org/tracker/data/json"
)

type linuxList struct {
	At     time.Time            `json:"at"` // up to here every notice of Ubuntu was read
	Count  int                  `json:"count"`
	Debian map[string]time.Time `json:"debian,omitempty"` // by release
	Other  map[string]time.Time `json:"other,omitempty"`  // by key, such as rocky:9
}

func (h *Hub) linuxFile() string { return filepath.Join(h.dir, "weaknesses-linux.gz") }

func (h *Hub) linuxInfo() (info linuxList) {
	b, _ := shipped.ReadFile("linuxweak/list.json")
	_ = json.Unmarshal(b, &info)
	var own linuxList
	if b, err := os.ReadFile(h.linuxFile() + ".json"); err == nil && json.Unmarshal(b, &own) == nil && !own.At.Before(info.At) {
		return own
	}
	return
}

func (h *Hub) loadLinux() (linuxweak.Linux, error) {
	var shippedInfo linuxList
	b, _ := shipped.ReadFile("linuxweak/list.json")
	_ = json.Unmarshal(b, &shippedInfo)
	if info := h.linuxInfo(); !info.At.Before(shippedInfo.At) {
		if f, err := os.Open(h.linuxFile()); err == nil {
			defer f.Close()
			if l, err := linuxweak.LoadLinux(f); err == nil && len(l) > 0 {
				return l, nil
			}
		}
	}
	f, err := shipped.Open("linuxweak/list.gz")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return linuxweak.LoadLinux(f)
}

var ubuntuReleases = []string{"20.04", "22.04", "24.04", "25.10", "26.04"}

// linuxNote says why a device can't be compared, or nothing.
func linuxNote(f *Facts) string {
	switch d := f.Values["distro"]; {
	case d == "":
		return "This device didn't say which Linux it has. Install its agent again."
	case d == "ubuntu" && slices.Contains(ubuntuReleases, f.Values["release"]), d == "debian" && f.Values["codename"] != "":
		return ""
	case d == "ubuntu":
		return "There is no list for Ubuntu " + f.Values["release"] + "."
	}
	if k := linuxKey(f); k != "" && (!strings.HasSuffix(k, ":") || k == "opensuse-tumbleweed:") {
		return ""
	}
	return "There is no list for this kind of Linux yet. Update this device with its own package manager."
}

func sourceOf(s Software) (pkg, version string) {
	pkg, version = s.Name, s.Version
	if s.Source != "" {
		p, v, ok := strings.Cut(s.Source, " ")
		if pkg = p; ok {
			version = v
		}
	}
	// The kernel that is signed for Secure Boot is built from the ordinary one.
	if strings.HasPrefix(pkg, "linux-signed") {
		pkg = "linux" + strings.TrimPrefix(pkg, "linux-signed")
	}
	return
}

func linuxRows(l linuxweak.Linux, used map[string]bool, f *Facts) (rows []weakRow, checked int) {
	if linuxNote(f) != "" {
		return
	}
	release := linuxKey(f)
	newest, shown, from := map[string]string{}, map[string][]string{}, map[string]string{}
	for _, s := range f.Software {
		p, v := sourceOf(s)
		if byName(release) {
			from[s.Name] = p
			p, v = s.Name, s.Version
		} else {
			from[p] = p
		}
		checked++
		// Old kernels stay installed beside the new one; the newest is what starts.
		if o, ok := newest[p]; !ok || linuxweak.Compare(release, v, o) > 0 {
			newest[p] = v
		}
		shown[p] = append(shown[p], s.Name)
	}
	by := map[string]*weakRow{} // what was built from the same package is one row
	for _, n := range slices.Sorted(maps.Keys(newest)) {
		m, p := l.Match(release, n, newest[n]), from[n]
		if len(m) == 0 {
			continue
		}
		r := by[p]
		if r == nil {
			r = &weakRow{Name: p, Prog: p, Version: newest[n]}
			by[p] = r
		}
		for _, x := range m {
			if r.Fix == "" || linuxweak.Compare(release, x.Fixed, r.Fix) > 0 {
				r.Fix = x.Fixed
			}
			if i := slices.IndexFunc(r.Holes, func(h weakHole) bool { return h.ID == x.ID }); i >= 0 {
				if t := r.Holes[i].Text; len(t) < 200 && !strings.Contains(t, shown[n][0]) {
					r.Holes[i].Text += ", " + shown[n][0]
				}
				continue
			}
			r.Total++
			r.Closes++
			if used[x.ID] {
				r.Used++
			}
			r.Worst = max(r.Worst, x.Score)
			names := shown[n]
			r.Holes = append(r.Holes, weakHole{x.ID, x.Score, used[x.ID], "In " + strings.Join(names[:min(len(names), 4)], ", "), x.Fixed})
		}
	}
	for _, r := range by {
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if (a.Used > 0) != (b.Used > 0) {
			return a.Used > 0
		}
		if a.Worst != b.Worst {
			return a.Worst > b.Worst
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Name < b.Name
	})
	return
}

var reNotice = regexp.MustCompile(`^(\S+?),(USN-\d+-\d+)$`)

func fetchList(url string) (io.ReadCloser, error) {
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
		_ = res.Body.Close()
		return nil, fmt.Errorf("%s answered %s", r.URL.Host, res.Status)
	}
	return res.Body, nil
}

// updateLinux gets what is new for the kinds of Linux there are here. Only which
// distribution and release shows from the outside, never the packages.
func (h *Hub) updateLinux() error {
	debian, others, ubuntu := map[string]string{}, map[string]bool{}, false
	h.mu.Lock()
	for id, r := range h.facts {
		if h.devs[id] == nil || r.Facts.OS != "linux" || linuxNote(&r.Facts) != "" {
			continue
		}
		switch r.Facts.Values["distro"] {
		case "debian":
			debian[r.Facts.Values["release"]] = r.Facts.Values["codename"]
		case "ubuntu":
			ubuntu = true
		default:
			others[linuxKey(&r.Facts)] = true
		}
	}
	h.mu.Unlock()
	if !ubuntu && len(debian)+len(others) == 0 {
		return nil
	}
	l, err := h.loadLinux()
	if err != nil {
		return err
	}
	info, began := h.linuxInfo(), time.Now()
	if info.Debian == nil {
		info.Debian = map[string]time.Time{}
	}
	if info.Other == nil {
		info.Other = map[string]time.Time{}
	}
	var failed []error // one that can't be reached doesn't hold up the others
	if err := func() error {
		if !ubuntu {
			return nil
		}
		h.weak.say("Downloading Ubuntu's notices", "")
		b, err := fetchList(ubuntuNotices + "modified_id.csv")
		if err != nil {
			return err
		}
		var ids []string
		rows, s := 0, bufio.NewScanner(io.LimitReader(b, 200<<20))
		for s.Scan() {
			rows++
			m := reNotice.FindStringSubmatch(strings.TrimSpace(s.Text()))
			if m == nil {
				continue
			}
			if t, err := time.Parse(time.RFC3339, m[1]); err == nil && t.After(info.At.Add(-24*time.Hour)) {
				ids = append(ids, m[2])
			}
		}
		_ = b.Close()
		if s.Err() != nil || rows == 0 {
			return errors.New("the list of notices didn't arrive")
		}
		if len(ids) > 5000 {
			return errors.New("there are too many new notices: a newer Elucetic has them")
		}
		for i, id := range ids {
			if i%20 == 0 {
				h.weak.say(fmt.Sprintf("Reading notice %d of %d", i+1, len(ids)), "")
			}
			b, err := fetchList(ubuntuNotices + id + ".json")
			if err != nil {
				return err
			}
			x, err := io.ReadAll(io.LimitReader(b, 64<<20))
			_ = b.Close()
			if err != nil {
				return err
			}
			if err := l.Notice(x); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
		}
		info.At = began
		return nil
	}(); err != nil {
		failed = append(failed, err)
	}
	if err := func() error {
		for release, codename := range debian {
			h.weak.say("Downloading Debian's list", "")
			b, err := fetchList(debianTracker)
			if err != nil {
				return err
			}
			fresh := linuxweak.Linux{}
			err = fresh.Debian(io.LimitReader(b, 1<<30), codename, release)
			_ = b.Close()
			if err != nil {
				return err
			}
			k := "debian:" + release
			if len(fresh[k]) < 100 || len(fresh[k]) < len(l[k])/2 {
				return errors.New("Debian's list isn't whole")
			}
			l[k], info.Debian[release] = fresh[k], began
		}
		return nil
	}(); err != nil {
		failed = append(failed, err)
	}
	for _, k := range slices.Sorted(maps.Keys(others)) {
		_, _, every := osvPlace(k)
		if len(l[k]) > 0 && time.Since(info.Other[k]) < every {
			continue
		}
		h.weak.say("Downloading the list for "+strings.Replace(k, ":", " ", 1), "")
		fresh, err := h.fetchOther(k)
		if err == nil && (len(fresh[k]) < 50 || len(fresh[k]) < len(l[k])/2) {
			err = errors.New("the list isn't whole")
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", strings.Replace(k, ":", " ", 1), err))
			continue
		}
		l[k], info.Other[k] = fresh[k], began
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
		err = os.Rename(f.Name(), h.linuxFile())
	}
	info.Count = l.Count()
	if err == nil {
		err = writeFile(h.linuxFile()+".json", info)
	}
	return errors.Join(append(failed, err)...)
}

// getMissing fetches the list for a device that was just added, without waiting for the next day.
func (h *Hub) getMissing() bool {
	if !h.listMissing() || !h.weak.work.TryLock() {
		return true
	}
	err := h.updateLinux()
	h.weak.work.Unlock() // comparing takes it again
	h.weak.say("Comparing", "")
	e, told := h.Assess(""), ""
	if err != nil {
		told = "The list for Linux could not be updated: " + err.Error() + "."
	}
	h.weak.say("", told)
	return err == nil && e == nil
}

// listMissing: there is a device whose list was never fetched.
func (h *Hub) listMissing() bool {
	info := h.linuxInfo()
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, r := range h.facts {
		if h.devs[id] != nil && r.Facts.OS == "linux" && linuxNote(&r.Facts) == "" && !info.has(&r.Facts) {
			return true
		}
	}
	return false
}

// has says whether the list for this device is there.
func (i *linuxList) has(f *Facts) bool {
	switch f.Values["distro"] {
	case "ubuntu":
		return true
	case "debian":
		return !i.Debian[f.Values["release"]].IsZero()
	}
	return !i.Other[linuxKey(f)].IsZero()
}

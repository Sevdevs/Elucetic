// Package linuxweak: what the makers of a distribution say about their own packages. They fix a
// weakness in the version they ship, so the version number alone says nothing: only
// their own notices do. Ubuntu's come from its security team, by way of OSV; the others are
// in rpm.go.
package linuxweak

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"strings"
)

// Flaw is one weakness in a package, and the version of the package that closes it.
type Flaw struct {
	ID    string
	Score float64
	Fixed string
}

func (f Flaw) MarshalJSON() ([]byte, error) { return json.Marshal([]any{f.ID, f.Score, f.Fixed}) }

func (f *Flaw) UnmarshalJSON(b []byte) error {
	var x [3]any
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	a, ok1 := x[0].(string)
	s, ok2 := x[1].(float64)
	v, ok3 := x[2].(string)
	if !ok1 || !ok2 || !ok3 {
		return errors.New("not a weakness")
	}
	*f = Flaw{a, s, v}
	return nil
}

// Linux is by release ("ubuntu:24.04"), then by source package.
type Linux map[string]map[string][]Flaw

func (l Linux) Add(release, pkg string, f Flaw) {
	if l[release] == nil {
		l[release] = map[string][]Flaw{}
	}
	fs := l[release][pkg]
	for i := range fs {
		if fs[i].ID == f.ID && stream(release, pkg, fs[i].Fixed) == stream(release, pkg, f.Fixed) { // a later notice corrects something else: the first fix counts
			if Compare(release, f.Fixed, fs[i].Fixed) < 0 {
				fs[i].Fixed = f.Fixed
			}
			fs[i].Score = max(fs[i].Score, f.Score)
			return
		}
	}
	l[release][pkg] = append(fs, f)
}

func (l Linux) Count() (n int) {
	for _, r := range l {
		for _, p := range r {
			n += len(p)
		}
	}
	return
}

// Match gives what is wrong with one version of a package.
func (l Linux) Match(release, pkg, version string) (out []Flaw) {
	for _, f := range l[release][pkg] {
		if stream(release, pkg, version) == stream(release, pkg, f.Fixed) && Compare(release, version, f.Fixed) < 0 {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return
}

func (l Linux) Write(w io.Writer) error {
	z, _ := gzip.NewWriterLevel(w, 9)
	if err := json.NewEncoder(z).Encode(l); err != nil {
		return err
	}
	return z.Close()
}

func LoadLinux(r io.Reader) (l Linux, err error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	err = json.NewDecoder(io.LimitReader(z, 1<<30)).Decode(&l)
	return l, err
}

// Notice reads one of Ubuntu's security notices (USN) in OSV's format.
func (l Linux) Notice(b []byte) error {
	var n struct {
		ID        string
		Withdrawn string
		Summary   string
		Details   string
		Affected  []struct {
			Package struct{ Ecosystem, Name string }
			Ranges  []struct {
				Type   string
				Events []struct{ Fixed string }
			}
			More struct {
				Map struct {
					CVEs []struct {
						ID       string
						Severity []struct{ Type, Score string }
					} `json:"cves"`
				} `json:"cves_map"`
			} `json:"database_specific"`
		}
	}
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	if !strings.HasPrefix(n.ID, "USN-") {
		return errors.New("this isn't a security notice of Ubuntu")
	}
	if n.Withdrawn != "" {
		return nil
	}
	// Some notices close a hole that has no CVE number, or finish a fix that wasn't whole.
	// A notice that only repairs what an earlier update broke is no weakness.
	repair := strings.Contains(strings.ToLower(n.Summary), "regression") || strings.HasSuffix(n.Summary, " update")
	bare := !repair || strings.Contains(n.Details, "incomplete")
	for _, a := range n.Affected {
		p := strings.Split(a.Package.Ecosystem, ":")
		if len(p) < 2 || p[0] != "Ubuntu" || p[1] == "Pro" || len(p[1]) != 5 { // the fixes of Pro aren't for everybody
			continue
		}
		fixed := ""
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					fixed = e.Fixed
				}
			}
		}
		if fixed == "" || a.Package.Name == "" {
			continue
		}
		if len(a.More.Map.CVEs) == 0 && bare {
			l.Add("ubuntu:"+p[1], a.Package.Name, Flaw{n.ID, 0, fixed})
		}
		for _, c := range a.More.Map.CVEs {
			if !strings.HasPrefix(c.ID, "CVE-") {
				continue
			}
			score, own := 0.0, 0.0
			for _, s := range c.Severity {
				switch s.Type {
				case "CVSS_V3":
					if score == 0 {
						score = CVSS3(s.Score)
					}
				case "Ubuntu":
					own = map[string]float64{"negligible": 1, "low": 3, "medium": 5.5, "high": 8, "critical": 9.5}[s.Score]
				}
			}
			if score == 0 || own > score {
				score = own
			}
			l.Add("ubuntu:"+p[1], a.Package.Name, Flaw{c.ID, score, fixed})
		}
	}
	return nil
}

// Debian reads the list of Debian's security tracker (tracker/data/json) for one release.
func (l Linux) Debian(r io.Reader, codename, release string) error {
	d := json.NewDecoder(r)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errors.New("this isn't Debian's list")
	}
	type entry struct {
		Releases map[string]struct {
			Status  string `json:"status"`
			Fixed   string `json:"fixed_version"`
			Urgency string `json:"urgency"`
		} `json:"releases"`
	}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return err
		}
		pkg, _ := k.(string)
		var m map[string]entry
		if err := d.Decode(&m); err != nil {
			return err
		}
		for id, e := range m {
			x, ok := e.Releases[codename]
			if !ok || x.Status != "resolved" || x.Fixed == "" || x.Fixed == "0" || !strings.HasPrefix(id, "CVE-") {
				continue // "0": this release never had it
			}
			l.Add("debian:"+release, pkg, Flaw{id, map[string]float64{"unimportant": 1, "low": 3, "medium": 5.5, "high": 8}[strings.TrimSuffix(x.Urgency, "**")], x.Fixed})
		}
	}
	return nil
}

// ---- comparing versions as dpkg does --------------------------------------------------

func DebCompare(a, b string) int {
	ea, a := epoch(a)
	eb, b := epoch(b)
	if c := part(ea, eb); c != 0 {
		return c
	}
	ua, ra := revision(a)
	ub, rb := revision(b)
	if c := part(ua, ub); c != 0 {
		return c
	}
	return part(ra, rb)
}

func epoch(v string) (string, string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		return e, rest
	}
	return "0", v
}

func revision(v string) (string, string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func rank(s string, i int) int {
	if i >= len(s) || digit(s[i]) {
		return 0
	}
	c := s[i]
	switch {
	case c == '~': // before everything, even the end
		return -1
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		return int(c)
	}
	return int(c) + 256
}

func part(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !digit(a[i]) || j < len(b) && !digit(b[j]) {
			x, y := rank(a, i), rank(b, j)
			if x != y {
				return sign(x - y)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && digit(a[i]) && j < len(b) && digit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && digit(a[i]) {
			return 1
		}
		if j < len(b) && digit(b[j]) {
			return -1
		}
		if first != 0 {
			return sign(first)
		}
	}
	return 0
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}

// ---- how bad: the CVSS 3 base score from its letters -----------------------------------

func CVSS3(v string) float64 {
	m := map[string]string{}
	for _, p := range strings.Split(v, "/") {
		if k, x, ok := strings.Cut(p, ":"); ok {
			m[k] = x
		}
	}
	changed := m["S"] == "C"
	look := func(k string, t map[string]float64) float64 {
		x, ok := t[m[k]]
		if !ok {
			return -1
		}
		return x
	}
	cia := map[string]float64{"H": .56, "L": .22, "N": 0}
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}
	if changed {
		pr = map[string]float64{"N": .85, "L": .68, "H": .5}
	}
	av, ac := look("AV", map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}), look("AC", map[string]float64{"L": .77, "H": .44})
	p, ui := look("PR", pr), look("UI", map[string]float64{"N": .85, "R": .62})
	c, i, a := look("C", cia), look("I", cia), look("A", cia)
	if min(av, ac, p, ui, c, i, a) < 0 {
		return 0
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0
	}
	s := impact + 8.22*av*ac*p*ui
	if changed {
		s *= 1.08
	}
	n := int(math.Round(min(s, 10) * 100000)) // round up to one decimal, as the standard says
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

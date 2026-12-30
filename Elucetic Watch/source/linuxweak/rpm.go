package linuxweak

// The distributions that use RPM or APK packages: Red Hat, Rocky, Alma, SUSE, openSUSE
// and Alpine. The first five publish their notices in OSV's format, Alpine has a list.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Compare gives the order of two versions the way that distribution sees it.
func Compare(release, a, b string) int {
	switch d, _, _ := strings.Cut(release, ":"); d {
	case "ubuntu", "debian":
		return DebCompare(a, b)
	case "alpine":
		return ApkCompare(a, b)
	}
	return RpmCompare(a, b)
}

// RpmCompare compares [epoch:]version[-release]. Some notices leave the epoch out; then
// it isn't compared.
func RpmCompare(a, b string) int {
	ea, ra, oka := strings.Cut(a, ":")
	eb, rb, okb := strings.Cut(b, ":")
	if oka && okb {
		if c := rpmPart(ea, eb); c != 0 {
			return c
		}
	}
	if oka {
		a = ra
	}
	if okb {
		b = rb
	}
	va, ra := revision(a)
	vb, rb := revision(b)
	if c := rpmPart(va, vb); c != 0 || ra == "" || rb == "" {
		return c
	}
	return rpmPart(ra, rb)
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// rpmPart is rpmvercmp: pieces of digits or letters, with ~ before and ^ after the end.
func rpmPart(a, b string) int {
	if a == b {
		return 0
	}
	skip := func(s string) string {
		for s != "" && !digit(s[0]) && !letter(s[0]) && s[0] != '~' && s[0] != '^' {
			s = s[1:]
		}
		return s
	}
	for a != "" || b != "" {
		a, b = skip(a), skip(b)
		ta, tb := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ca, cb := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ca || cb {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ca:
				return 1
			case !cb:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		kind := letter
		if digit(a[0]) {
			kind = digit
		}
		i, j := 0, 0
		for i < len(a) && kind(a[i]) {
			i++
		}
		for j < len(b) && kind(b[j]) {
			j++
		}
		if j == 0 { // a number is newer than a word
			if digit(a[0]) {
				return 1
			}
			return -1
		}
		x, y := a[:i], b[:j]
		a, b = a[i:], b[j:]
		if digit(x[0]) {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	return sign(len(a) - len(b))
}

var (
	reApk    = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]?)((?:_[a-z]+\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$`)
	reApkSuf = regexp.MustCompile(`_([a-z]+)(\d*)`)
	apkRank  = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
)

// ApkCompare compares versions as apk does: 1.2.3b_p1-r4.
func ApkCompare(a, b string) int {
	x, y := reApk.FindStringSubmatch(a), reApk.FindStringSubmatch(b)
	if x == nil || y == nil {
		return DebCompare(a, b)
	}
	na, nb := strings.Split(x[1], "."), strings.Split(y[1], ".")
	for i := 0; i < len(na) && i < len(nb); i++ {
		if i > 0 && (na[i][0] == '0' || nb[i][0] == '0') { // 1.05 is before 1.1, as after a comma
			if c := strings.Compare(na[i], nb[i]); c != 0 {
				return c
			}
			continue
		}
		if c := part(na[i], nb[i]); c != 0 {
			return c
		}
	}
	if len(na) != len(nb) {
		return sign(len(na) - len(nb))
	}
	if c := strings.Compare(x[2], y[2]); c != 0 {
		return c
	}
	sa, sb := reApkSuf.FindAllStringSubmatch(x[3], -1), reApkSuf.FindAllStringSubmatch(y[3], -1)
	for i := 0; i < len(sa) || i < len(sb); i++ {
		ra, rb, ma, mb := 0, 0, "0", "0"
		if i < len(sa) {
			ra, ma = apkRank[sa[i][1]], "0"+sa[i][2]
		}
		if i < len(sb) {
			rb, mb = apkRank[sb[i][1]], "0"+sb[i][2]
		}
		if ra != rb {
			return sign(ra - rb)
		}
		if c := part(ma, mb); c != 0 {
			return c
		}
	}
	return part("0"+x[4], "0"+y[4])
}

// Several versions of PostgreSQL, PHP or Node.js live side by side in Red Hat's modules, and
// a fix for one says nothing about another. stream tells them apart.
var twoParts = regexp.MustCompile(`^(php|ruby|rubygem|perl|python|mariadb|nginx|maven|mod_|varnish|redis|subversion|postgresql|swig|container|podman|buildah|skopeo|runc)`)

func stream(release, pkg, v string) string {
	if strings.HasPrefix(release, "ubuntu:") || strings.HasPrefix(release, "debian:") || !strings.Contains(v, ".module") {
		return ""
	}
	if _, r, ok := strings.Cut(v, ":"); ok {
		v = r
	}
	p := strings.SplitN(v, ".", 3)
	if twoParts.MatchString(pkg) && len(p) > 2 && !(strings.HasPrefix(pkg, "postgresql") && len(p[0]) > 1) {
		return p[0] + "." + p[1]
	}
	return p[0]
}

// OSV reads one notice in OSV's format. which says for an ecosystem ("Rocky Linux:9")
// what release it is here, or nothing when it isn't asked for.
func (l Linux) OSV(b []byte, which func(string) string) error {
	var n struct {
		ID, Withdrawn, Summary     string
		Upstream, Related, Aliases []string
		Severity                   []struct{ Type, Score string }
		Affected                   []struct {
			Package  struct{ Ecosystem, Name string }
			Severity []struct{ Type, Score string }
			Ranges   []struct {
				Type   string
				Events []struct{ Introduced, Fixed string }
			}
		}
	}
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	if n.ID == "" {
		return errors.New("this isn't a notice")
	}
	if n.Withdrawn != "" {
		return nil
	}
	var ids []string
	for _, from := range [][]string{n.Upstream, n.Related, n.Aliases} {
		for _, id := range from {
			if len(id) < 40 && strings.HasPrefix(id, "CVE-") && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		if !strings.HasPrefix(n.ID, "RHSA-") && !strings.HasPrefix(n.ID, "RLSA-") && !strings.HasPrefix(n.ID, "ALSA-") && !strings.Contains(n.ID, "SUSE-SU-") {
			return nil // it repairs something else than security
		}
		ids = []string{n.ID}
	}
	rate := func(s []struct{ Type, Score string }) (v float64) {
		for _, x := range s {
			if x.Type == "CVSS_V3" {
				v = max(v, CVSS3(x.Score))
			}
		}
		return
	}
	score := rate(n.Severity)
	if score == 0 { // Alma and SUSE say it in a word
		w, _, _ := strings.Cut(n.Summary, ":")
		score = map[string]float64{"low": 3, "moderate": 5.5, "important": 8, "critical": 9.5}[strings.ToLower(w)]
	}
	for _, a := range n.Affected {
		rel := which(a.Package.Ecosystem)
		if rel == "" || a.Package.Name == "" || strings.HasSuffix(a.Package.Name, "-debuginfo") || strings.HasSuffix(a.Package.Name, "-debugsource") {
			continue
		}
		s := max(score, rate(a.Severity))
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed == "" || e.Fixed == "0" {
					continue
				}
				for _, id := range ids {
					l.Add(rel, a.Package.Name, Flaw{id, s, e.Fixed})
				}
			}
		}
	}
	return nil
}

// Alpine reads one of the lists of secdb.alpinelinux.org. A fix in version 0 means that
// Alpine never had the weakness.
func (l Linux) Alpine(r io.Reader, release string) error {
	var d struct {
		Version  string `json:"distroversion"`
		Packages json.RawMessage
	}
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return err
	}
	var ps []struct {
		Pkg struct {
			Name string          `json:"name"`
			Fix  json.RawMessage `json:"secfixes"`
		} `json:"pkg"`
	}
	if json.Unmarshal(d.Packages, &ps) != nil || len(ps) == 0 {
		return errors.New("this isn't Alpine's list")
	}
	if d.Version != "" && strings.TrimPrefix(d.Version, "v") != release {
		return fmt.Errorf("this is the list of Alpine %s", d.Version)
	}
	for _, p := range ps {
		var fix map[string]json.RawMessage // an empty one is sometimes a list
		if json.Unmarshal(p.Pkg.Fix, &fix) != nil {
			continue
		}
		for v, raw := range fix {
			var ids []string
			if v == "0" || json.Unmarshal(raw, &ids) != nil {
				continue
			}
			for _, s := range ids {
				for _, id := range strings.Fields(s) { // the same one can have more names
					if strings.HasPrefix(id, "CVE-") {
						l.Add("alpine:"+release, p.Pkg.Name, Flaw{id, 0, v})
						break
					}
				}
			}
		}
	}
	return nil
}

// Package weak finds the known weaknesses (CVEs) in installed software. The list is
// the US National Vulnerability Database (NVD). It is downloaded as a whole and
// compared here, so nobody learns what is installed.
//
// Only programs in programs.json are compared: which name Windows shows belongs to
// which entry in the database was looked up by hand. Everything else is reported as
// not checked, never as safe.
package weak

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed programs.json
var programsJSON []byte

type program struct {
	Find    string   `json:"find"` // the name Windows shows
	Name    string   `json:"name"`
	CPE     []string `json:"cpe"`     // vendor:product in the database
	CNA     []string `json:"cna"`     // vendor|product as the maker reports it; * at the end: anything
	Version string   `json:"version"` // where the version is in the name, when Windows' own version field differs
	Edition string   `json:"edition"`
	// Browsers built on Chrome's engine have its weaknesses too, by its first number.
	Chromium bool `json:"chromium"`
	// Third numbers from here up belong to another product (.NET: 9.0.300 is the SDK, 9.0.12 the program).
	Below int `json:"below"`

	find, version *regexp.Regexp
}

var (
	programs []*program
	byCPE    = map[string][]*program{}
	byCNA    = map[string][]*program{}
	byStart  []starts
)

type starts struct {
	vendor, product string
	p               *program
}

// Windows itself is compared by its build number.
const windows = "Windows"

func init() {
	if err := json.Unmarshal(programsJSON, &programs); err != nil {
		panic(err)
	}
	for _, p := range programs {
		p.find = regexp.MustCompile(p.Find)
		if p.Version != "" {
			p.version = regexp.MustCompile(p.Version)
		}
		for _, c := range p.CPE {
			byCPE[c] = append(byCPE[c], p)
		}
		for _, c := range p.CNA {
			v, name, _ := strings.Cut(strings.ToLower(c), "|")
			if s, ok := strings.CutSuffix(name, "*"); ok {
				byStart = append(byStart, starts{v, s, p})
			} else {
				byCNA[v+"|"+name] = append(byCNA[v+"|"+name], p)
			}
		}
	}
}

// Range is a span of versions that have the weakness.
type Range struct {
	From    string `json:"a,omitempty"` // empty: from the first
	After   bool   `json:"x,omitempty"` // From itself doesn't have it
	To      string `json:"b,omitempty"`
	Through bool   `json:"i,omitempty"` // To itself still has it
	Edition string `json:"e,omitempty"`
}

func (r Range) has(v string) bool {
	if c := Compare(v, r.From); r.From != "" && (c < 0 || c == 0 && r.After) {
		return false
	}
	c := Compare(v, r.To)
	return c < 0 || c == 0 && r.Through
}

// Hole is one weakness in one program.
type Hole struct {
	ID     string  `json:"id"`
	Prog   string  `json:"p"`
	Score  float64 `json:"s,omitempty"` // CVSS, 0 to 10; 0: nobody rated it yet
	Used   bool    `json:"u,omitempty"` // attackers use it, says CISA
	Text   string  `json:"t"`
	Ranges []Range `json:"r"`
}

// Lookup says which program of the list this is, and its version. ok is false when it isn't in the list.
func Lookup(name, version string) (prog, ver string, ok bool) {
	for _, p := range programs {
		if !p.find.MatchString(name) {
			continue
		}
		if p.version != nil {
			m := p.version.FindStringSubmatch(name)
			if m == nil {
				m = p.version.FindStringSubmatch(version)
			}
			if m == nil {
				return "", "", false
			}
			version = m[1]
		}
		if version == "" || version[0] < '0' || version[0] > '9' {
			return "", "", false
		}
		return p.Name, version, true
	}
	return "", "", false
}

func named(prog string) *program {
	for _, p := range programs {
		if p.Name == prog {
			return p
		}
	}
	return &program{}
}

// Found is a weakness this version has, and the first version without it when that is known.
type Found struct {
	Hole
	Fixed string
	Last  string // the last version with it, when that is all that is known
}

// Match gives the weaknesses of one program in this version, worst first.
func (l List) Match(prog, version string) (out []Found) {
	p := named(prog)
	ed := p.Edition
	for _, h := range l[prog] {
		own := false // does it speak about exactly this edition?
		for _, r := range h.Ranges {
			own = own || ed != "" && r.Edition == ed
		}
		for _, r := range h.Ranges {
			if own && r.Edition != ed || !own && r.Edition != "" && (r.Edition != "-" || ed != "") { // "-": only the plain edition
				continue
			}
			if r.has(version) {
				f := Found{Hole: h}
				if f.Fixed = r.To; r.Through {
					f.Fixed, f.Last = "", r.To
				}
				out = append(out, f)
				break
			}
		}
	}
	if p.Chromium {
		major, _, _ := strings.Cut(version, ".")
		for _, f := range l.Match("Google Chrome", major+".999999") { // still open in the last Chrome with that first number
			out = append(out, Found{Hole: f.Hole})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Used != b.Used {
			return a.Used
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.ID > b.ID
	})
	return
}

// List is every weakness of the programs in the list, by program.
type List map[string][]Hole

// ---- versions --------------------------------------------------------------------

type part struct {
	n    int
	word string
}

var (
	reParts = regexp.MustCompile(`[0-9]+|[a-z]+`)
	early   = map[string]bool{"alpha": true, "beta": true, "rc": true, "pre": true, "preview": true, "dev": true, "a": false, "b": false}
)

func parts(v string) (out []part) {
	v = strings.TrimPrefix(strings.ToLower(v), "v")
	v = strings.ReplaceAll(v, ".windows.", ".") // Git for Windows
	v, _, _ = strings.Cut(v, "+")
	for _, s := range reParts.FindAllString(v, -1) {
		if n, err := strconv.Atoi(s); err == nil {
			out = append(out, part{n: n})
		} else {
			out = append(out, part{word: s})
		}
	}
	for len(out) > 0 && out[len(out)-1] == (part{}) { // 1.2.0 is 1.2
		out = out[:len(out)-1]
	}
	return
}

// Compare says whether version a is older (-1), the same (0) or newer (1) than b.
// A beta comes before its version, a letter (1.1.1k) after it.
func Compare(a, b string) int {
	x, y := parts(a), parts(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q part
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p == q {
			continue
		}
		rank := func(p part) int {
			switch {
			case p.word == "":
				return 2 * min(p.n, 1) // nothing or 0; then any number
			case early[p.word]:
				return -1
			}
			return 1
		}
		if s, t := rank(p), rank(q); s != t {
			return sign(s - t)
		}
		if p.word != q.word {
			return sign(strings.Compare(p.word, q.word))
		}
		return sign(p.n - q.n)
	}
	return 0
}

func sign(n int) int { return max(-1, min(1, n)) }

// Used are the numbers of the weaknesses that attackers are known to use.
func (l List) Used() map[string]bool {
	m := map[string]bool{}
	for _, hs := range l {
		for _, h := range hs {
			if h.Used {
				m[h.ID] = true
			}
		}
	}
	return m
}

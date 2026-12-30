package weak

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

// The database as NVD publishes it (feed version 2.0). Only what is used here.
type cve struct {
	ID           string `json:"id"`
	Status       string `json:"vulnStatus"`
	Used         string `json:"cisaExploitAdd"`
	Descriptions []struct {
		Lang, Value string
	} `json:"descriptions"`
	Metrics        map[string]json.RawMessage `json:"metrics"`
	Configurations []struct {
		Operator string
		Nodes    []struct {
			Match []cpeMatch `json:"cpeMatch"`
		}
	} `json:"configurations"`
	Affected []struct {
		Data []struct {
			Vendor, Product string
			Platforms       []string
			Versions        []struct {
				Version, Status string
				Below           string `json:"lessThan"`
				Through         string `json:"lessThanOrEqual"`
				Type            string `json:"versionType"`
			}
		} `json:"affectedData"`
	} `json:"affected"`
}

type cpeMatch struct {
	Vulnerable bool
	Criteria   string
	From       string `json:"versionStartIncluding"`
	After      string `json:"versionStartExcluding"`
	Below      string `json:"versionEndExcluding"`
	Through    string `json:"versionEndIncluding"`
}

// Read takes a feed and hands over every weakness of the programs in the list. gone
// gets every other CVE number: in an update, that one may have been in the list before.
func Read(r io.Reader, add func(Hole), gone func(id string)) (n int, err error) {
	d := json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return 0, errors.New("this is not the database")
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return n, err
		}
		if key != "vulnerabilities" && key != "cve_items" { // the second is what the mirror on GitHub calls it
			var skip json.RawMessage
			if err := d.Decode(&skip); err != nil {
				return n, err
			}
			continue
		}
		if t, err := d.Token(); err != nil || t != json.Delim('[') {
			return n, errors.New("this is not the database")
		}
		for d.More() {
			var v struct {
				CVE *cve `json:"cve"`
				cve
			}
			if err := d.Decode(&v); err != nil {
				return n, err
			}
			c := v.CVE
			if c == nil {
				c = &v.cve
			}
			n++
			hs := c.holes()
			if len(hs) == 0 && gone != nil {
				gone(c.ID)
			}
			for _, h := range hs {
				add(h)
			}
		}
		if _, err := d.Token(); err != nil {
			return n, err
		}
	}
	if n == 0 {
		return 0, errors.New("the database came without anything in it")
	}
	return n, nil
}

// split takes a CPE name apart: cpe:2.3:a:mozilla:firefox:version:update:edition:language:sw_edition:target_sw:...
func split(c string) []string {
	c = strings.ReplaceAll(c, `\:`, "\x00")
	p := strings.Split(c, ":")
	for i := range p {
		p[i] = strings.ReplaceAll(p[i], "\x00", `\:`)
	}
	return p
}

var reBuild = regexp.MustCompile(`^10\.0\.(\d{5})\.\d+$`)

func (c *cve) holes() []Hole {
	if c.Status == "Rejected" {
		return nil
	}
	found := map[string][]Range{}
	put := func(prog string, r Range) {
		if !r.usable(named(prog)) {
			return
		}
		for _, x := range found[prog] {
			if x == r {
				return
			}
		}
		found[prog] = append(found[prog], r)
	}
	for _, conf := range c.Configurations {
		elsewhere := false // it is about this program on another system only
		if conf.Operator == "AND" {
			systems, win := 0, false
			for _, n := range conf.Nodes {
				for _, m := range n.Match {
					if p := split(m.Criteria); len(p) > 5 && p[2] == "o" {
						systems++
						win = win || p[3] == "microsoft" && strings.HasPrefix(p[4], "windows")
					}
				}
			}
			elsewhere = systems > 0 && !win
		}
		for _, n := range conf.Nodes {
			for _, m := range n.Match {
				p := split(m.Criteria)
				if !m.Vulnerable || len(p) < 13 {
					continue
				}
				r := Range{From: m.From, To: m.Below}
				if m.After != "" {
					r.From, r.After = m.After, true
				}
				if m.Through != "" {
					r.To, r.Through = m.Through, true
				}
				if p[2] == "o" {
					if b := reBuild.FindStringSubmatch(r.To); p[3] == "microsoft" && b != nil {
						r.From = "10.0." + b[1]
						put(windows, r)
					}
					continue
				}
				ps := byCPE[p[3]+":"+p[4]]
				if len(ps) == 0 || elsewhere || !(p[10] == "*" || p[10] == "-" || p[10] == "windows") {
					continue
				}
				if r.To == "" {
					// One exact version. "Every version" (*) without an end is left out: it nearly always means
					// that nobody filled in where it ends.
					if r.From != "" || p[5] == "*" || p[5] == "-" || !(p[6] == "*" || p[6] == "-") {
						continue
					}
					r = Range{From: plain(p[5]), To: plain(p[5]), Through: true}
				}
				if p[9] != "*" {
					r.Edition = p[9]
				}
				for _, x := range ps {
					put(x.Name, r)
				}
			}
		}
	}
	if len(found) == 0 { // nobody at NVD has looked at it yet: what the maker said
		for _, a := range c.Affected {
			for _, d := range a.Data {
				vendor, product := strings.ToLower(d.Vendor), strings.ToLower(d.Product)
				ps := byCNA[vendor+"|"+product]
				for _, s := range byStart {
					if s.vendor == vendor && strings.HasPrefix(product, s.product) && !strings.Contains(product, "linux") && !strings.Contains(product, "mac") {
						ps = append(ps[:len(ps):len(ps)], s.p)
					}
				}
				win := vendor == "microsoft" && strings.HasPrefix(product, "windows ")
				if len(ps) == 0 && !win || !forWindows(d.Platforms) {
					continue
				}
				for _, v := range d.Versions {
					r := Range{From: v.Version, To: v.Below}
					switch {
					case v.Status != "affected" || v.Type == "git" || !digit(v.Version):
						continue
					case v.Below != "":
					case v.Through != "":
						r.To, r.Through = v.Through, true
						if s, ok := strings.CutSuffix(v.Through, ".*"); ok {
							r.To = s + ".99999999"
						}
					default:
						r.To, r.Through = v.Version, true
					}
					if !digit(r.To) {
						continue
					}
					if win {
						if b := reBuild.FindStringSubmatch(r.To); b != nil {
							r.From = "10.0." + b[1]
							put(windows, r)
						}
						continue
					}
					if Compare(r.From, r.To) == 0 { // Chrome writes "148.0.1, before 148.0.1" and means everything before
						if !r.Through {
							r.From = ""
						}
					}
					for _, x := range ps {
						put(x.Name, r)
					}
				}
			}
		}
	}
	out := make([]Hole, 0, len(found))
	for prog, rs := range found {
		out = append(out, Hole{ID: c.ID, Prog: prog, Score: c.score(), Used: c.Used != "", Text: c.text(), Ranges: rs})
	}
	return out
}

var (
	reDate     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reHalfYear = regexp.MustCompile(`(?i)^(\d\d)H([12])(?:u(\d+))?$`)
)

// usable tidies a range. false: its end can't be compared with a version that Windows shows.
func (r *Range) usable(p *program) bool {
	for _, v := range []*string{&r.From, &r.To} {
		if m := reHalfYear.FindStringSubmatch(*v); m != nil && strings.HasPrefix(p.Name, "VMware") {
			// 25H2 is 25.0.0, 26H1u1 is 26.0.1 and 26H2 is 26.5.0
			mid := "0"
			if m[2] == "2" && m[1] > "25" {
				mid = "5"
			}
			*v = m[1] + "." + mid + "." + max(m[3], "0")
		}
	}
	if reDate.MatchString(r.To) || strings.ContainsAny(r.To, ", ") {
		return false
	}
	if x := parts(r.To); p.Below > 0 && len(x) > 2 && x[2].n >= p.Below {
		return false
	}
	return true
}

func plain(s string) string { return strings.ReplaceAll(s, `\`, "") }

func digit(s string) bool {
	s = strings.TrimPrefix(s, "v")
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

func forWindows(ps []string) bool {
	if len(ps) == 0 {
		return true
	}
	other := false
	for _, p := range ps {
		p = strings.ToLower(p)
		if strings.Contains(p, "win") || strings.Contains(p, "x64") || strings.Contains(p, "32-bit") || strings.Contains(p, "all") || p == "unknown" || p == "n/a" {
			return true
		}
		other = other || strings.Contains(p, "linux") || strings.Contains(p, "mac") || strings.Contains(p, "android") || strings.Contains(p, "ios")
	}
	return !other
}

func (c *cve) score() float64 {
	for _, k := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"} {
		var ms []struct {
			Type string
			Data struct {
				Score float64 `json:"baseScore"`
			} `json:"cvssData"`
		}
		if json.Unmarshal(c.Metrics[k], &ms) != nil {
			continue
		}
		s := 0.0
		for _, m := range ms {
			if m.Type == "Primary" && m.Data.Score > 0 { // NVD's own opinion
				return m.Data.Score
			}
			s = max(s, m.Data.Score)
		}
		if s > 0 {
			return s
		}
	}
	return 0
}

func (c *cve) text() string {
	s := ""
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			s = strings.Join(strings.Fields(d.Value), " ")
			break
		}
	}
	const most = 180
	if len(s) > most {
		cut := strings.LastIndexByte(s[:most], ' ')
		if cut < 100 {
			cut = most
		}
		s = strings.ToValidUTF8(s[:cut], "") + "…"
	}
	return s
}

// Write keeps a list as one line per weakness, packed. Load reads it back.
func (l List) Write(w io.Writer) error {
	z, _ := gzip.NewWriterLevel(w, gzip.BestCompression)
	e := json.NewEncoder(z)
	for _, p := range append([]*program{{Name: windows}}, programs...) {
		for _, h := range l[p.Name] {
			if err := e.Encode(h); err != nil {
				return err
			}
		}
	}
	return z.Close()
}

func Load(r io.Reader) (List, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	l, d := List{}, json.NewDecoder(z)
	for {
		var h Hole
		if err := d.Decode(&h); err == io.EOF {
			return l, nil
		} else if err != nil {
			return nil, err
		}
		l[h.Prog] = append(l[h.Prog], h)
	}
}

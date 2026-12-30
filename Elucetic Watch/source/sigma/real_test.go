package sigma

// Against real events: SIGMA_DIR is a copy of the SigmaHQ rules, SIGMA_EVENTS a
// folder with events, one XML text as JSON a line.

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		}
		EventID  int
		Level    int
		Channel  string
		Computer string
	}
	EventData struct {
		Data []struct {
			Name string `xml:"Name,attr"`
			V    string `xml:",chardata"`
		}
	}
	UserData struct {
		Any []struct {
			F []struct {
				XMLName xml.Name
				V       string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	}
}

func fromXML(raw string) []*Event {
	var x xmlEvent
	if xml.Unmarshal([]byte(raw), &x) != nil {
		return nil
	}
	f := map[string]string{"EventID": strconv.Itoa(x.System.EventID), "Provider_Name": x.System.Provider.Name, "Channel": x.System.Channel, "Level": strconv.Itoa(x.System.Level), "Computer": x.System.Computer}
	var plain []string
	for _, d := range x.EventData.Data {
		if d.Name != "" {
			f[d.Name] = d.V
		} else {
			plain = append(plain, d.V)
		}
	}
	for _, a := range x.UserData.Any {
		for _, d := range a.F {
			f[d.XMLName.Local] = d.V
		}
	}
	if len(plain) > 0 {
		f["Data"] = strings.Join(plain, "\n")
	}
	return Windows(x.System.Channel, f)
}

func readAll(t *testing.T, dir string) (rs []*Rule) {
	why, n := map[string]int{}, 0
	_ = filepath.WalkDir(dir, func(p string, _ os.DirEntry, _ error) error {
		if !strings.HasSuffix(p, ".yml") {
			return nil
		}
		b, _ := os.ReadFile(p)
		ms, err := Read(string(b))
		if err != nil {
			t.Error(p, err)
		}
		for _, m := range ms {
			if m["detection"] == nil {
				continue
			}
			n++
			r, err := Compile(m)
			var s Skip
			if errors.As(err, &s) {
				why[s.Why]++
			} else if err != nil {
				t.Error(p, err)
			} else {
				rs = append(rs, r)
			}
		}
		return nil
	})
	t.Log(n, "rules,", len(rs), "usable; left out:", why)
	return
}

func eachEvent(t *testing.T, file string, f func([]*Event, string)) {
	h, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s := bufio.NewScanner(h)
	s.Buffer(nil, 16<<20)
	for s.Scan() {
		var raw string
		if json.Unmarshal(s.Bytes(), &raw) == nil {
			f(fromXML(raw), raw)
		}
	}
}

// Every rule must find the real attack that SigmaHQ recorded for it.
func TestRecordedAttacks(t *testing.T) {
	dir, evs := os.Getenv("SIGMA_DIR"), os.Getenv("SIGMA_ATTACKS")
	if dir == "" || evs == "" {
		t.Skip("SIGMA_DIR or SIGMA_ATTACKS isn't set")
	}
	by := map[string]*Rule{}
	for _, r := range readAll(t, dir) {
		by[r.ID] = r
	}
	ok, none := 0, 0
	fs, _ := filepath.Glob(evs + "/*.jsonl")
	for _, f := range fs {
		b := strings.TrimSuffix(filepath.Base(f), ".evtx.jsonl")
		r := by[b[strings.LastIndex(b, "__")+2:]]
		if r == nil {
			none++
			continue
		}
		n, first := 0, ""
		eachEvent(t, f, func(es []*Event, raw string) {
			first = raw
			for _, e := range es {
				if r.Match(e) {
					n++
				}
			}
		})
		if n == 0 {
			t.Errorf("%s (%s) missed its attack %.1500s", r.Title, r.ID, first)
		} else {
			ok++
		}
	}
	t.Log(ok, "found their attack;", none, "samples without a usable rule")
}

func TestNormalUse(t *testing.T) {
	dir, evs := os.Getenv("SIGMA_DIR"), os.Getenv("SIGMA_EVENTS")
	if dir == "" || evs == "" {
		t.Skip("SIGMA_DIR or SIGMA_EVENTS isn't set")
	}
	set := NewSet(readAll(t, dir))
	type c struct {
		r  *Rule
		n  int
		ex map[string]string
	}
	hits, n := map[string]*c{}, 0
	fs, _ := filepath.Glob(evs + "/*.jsonl")
	start := time.Now()
	for _, f := range fs {
		eachEvent(t, f, func(es []*Event, _ string) {
			n++
			for _, e := range es {
				for _, r := range set.Find(e) {
					if hits[r.ID] == nil {
						hits[r.ID] = &c{r, 0, e.Fields}
					}
					hits[r.ID].n++
				}
			}
		})
	}
	var l []*c
	for _, x := range hits {
		l = append(l, x)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].r.Level*1000000+l[i].n > l[j].r.Level*1000000+l[j].n })
	t.Log(n, "events in", time.Since(start), len(l), "rules fired")
	for _, x := range l {
		if x.r.Level >= High || os.Getenv("ALL") != "" {
			t.Logf("%d %6d %s | %s | %.70s | %.150s | %.120s", x.r.Level, x.n, x.r.ID, x.r.Status, x.r.Title, x.ex["CommandLine"], x.ex["Image"]+x.ex["TargetObject"]+x.ex["TargetFilename"])
		}
	}
}

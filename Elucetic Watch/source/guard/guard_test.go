package guard

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPick(t *testing.T) {
	now := time.Now()
	in := func(d time.Duration) time.Time { return now.Add(d) }
	l := Pick([]Entry{{"203.0.113.9", in(time.Hour)}, {"203.0.113.9", in(2 * time.Hour)}, {"203.0.113.10", in(-time.Second)}, {"127.0.0.1", in(time.Hour)}, {"::1", in(time.Hour)}, {"0.0.0.0", in(time.Hour)}, {"0.0.0.0/0", in(time.Hour)}, {"224.0.0.1", in(time.Hour)},
		{"10.0.0.1", in(time.Hour)}, {"::ffff:198.51.100.7", in(time.Hour)}, {"2001:db8::1", in(1e6 * time.Hour)}, {"1.2.3.4; drop", in(time.Hour)}, {"fe80::1%eth0", in(time.Hour)}}, []string{"10.0.0.0/8"}, now)
	var s []string
	for _, e := range l {
		s = append(s, e.IP)
	}
	if strings.Join(s, " ") != "198.51.100.7 2001:db8::1 203.0.113.9" || l[2].Until != in(2*time.Hour) || l[1].Until != in(Longest) {
		t.Errorf("%+v", l)
	}
	if !Listed(netip.MustParseAddr("192.168.1.5"), []string{"192.168.1.0/24"}) || Listed(netip.MustParseAddr("192.168.2.5"), []string{"192.168.1.0/24", "x"}) {
		t.Error("Listed")
	}
	many := make([]Entry, 5000)
	for i := range many {
		many[i] = Entry{netip.AddrFrom4([4]byte{100, 1, byte(i >> 8), byte(i)}).String(), in(time.Hour)}
	}
	if len(Pick(many, nil, now)) != Most {
		t.Error("no limit")
	}
}

func TestStep(t *testing.T) {
	p, last, n := filepath.Join(t.TempDir(), "blocks.json"), "", 0
	var got []Entry
	put := func(l []Entry, _ time.Time) error { got = l; n++; return nil }
	now := time.Now()
	write := func(l []Entry) { b, _ := json.Marshal(l); _ = os.WriteFile(p, b, 0o600) }
	write([]Entry{{"203.0.113.9", now.Add(time.Minute)}})
	_, _ = Step(p, nil, &last, put, now)
	if st, _ := Step(p, nil, &last, put, now); n != 1 || len(got) != 1 || st.Count != 1 {
		t.Error(n, got, st)
	}
	_ = os.WriteFile(p, []byte("{half"), 0o600)
	if _, err := Step(p, nil, &last, put, now); err == nil || n != 1 {
		t.Error("half a file must change nothing")
	}
	write([]Entry{{"203.0.113.9", now.Add(time.Minute)}})
	if _, _ = Step(p, nil, &last, put, now.Add(2*time.Minute)); n != 2 || len(got) != 0 {
		t.Error("it didn't end", got)
	}
	_ = os.Remove(p)
	last = "x"
	if _, _ = Step(p, nil, &last, put, now); len(got) != 0 {
		t.Error("no list means no blocks")
	}
	last = ""
	write([]Entry{{"203.0.113.9", now.Add(time.Minute)}})
	fails := func([]Entry, time.Time) error { return errors.New("no") }
	if st, err := Step(p, nil, &last, fails, now); err == nil || st.Error == "" || last != "" {
		t.Error("a failure must be told and tried again")
	}
}

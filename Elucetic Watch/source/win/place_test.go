package win

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"testing"
	"time"
)

func ev(at string, n int) string {
	return fmt.Sprintf("<Event><System><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID></System><EventData><Data><EventRecordID>99</EventRecordID></Data></EventData></Event>", at, n)
}

func TestPlaceGoesByNumber(t *testing.T) {
	const now, ahead = "2026-12-31T11:44:36.4990000Z", "2026-12-31T21:17:26.3394321Z"
	p, ok := Place{}.pass(ev(ahead, 169))
	if !ok || p.N != 169 || p.T != "2026-12-31T21:17:26.339" {
		t.Fatal(p, ok)
	}
	// Seen on a real Windows Server: the clock was ten hours ahead while it was installed.
	q, ok := p.pass(ev(now, 170))
	if !ok || q.N != 170 || q.T != milli(now) || p.after() != "(EventRecordID>169)" {
		t.Error("a clock that goes back hides what comes after it", q, p.after())
	}
	if _, again := q.pass(ev(now, 170)); again {
		t.Error("read twice")
	}
	if n, ok := q.pass("<Event/>"); ok || n.N != 170 {
		t.Error("an odd event moves the place")
	}
	if a := (Place{}).after(); a != "TimeCreated[timediff(@SystemTime) <= 86400000]" {
		t.Error(a)
	}
}

func TestPlaceOfAnEarlierVersion(t *testing.T) {
	var p Place
	if err := json.Unmarshal([]byte(`{"t":"2026-12-31T21:17:26.339","seen":[167,169,168]}`), &p); err != nil {
		t.Fatal(err)
	}
	if p = p.upgrade(); p.N != 169 || p.replaced(ev("2026-12-31T21:17:26.3394321Z", 169), "") {
		t.Error(p)
	}
	if b, _ := json.Marshal(p); string(b) != `{"n":169,"t":"2026-12-31T21:17:26.339"}` {
		t.Error(string(b))
	}
	if p = (Place{T: "2026-12-31T21:17:26.339"}).upgrade(); p.N != 0 {
		t.Error(p)
	}
}

func TestAnotherLogFile(t *testing.T) {
	p := Place{N: 500, T: "2026-12-31T12:00:00.123"}
	for _, c := range []struct {
		same, newest string
		want         bool
	}{
		{ev("2026-12-31T12:00:00.1234567Z", 500), ev("2026-12-31T12:00:05Z", 501), false}, // as it was
		{ev("2026-12-31T12:00:09Z", 500), ev("2026-12-31T12:00:10Z", 600), true},          // a new file that grew past the place
		{"", ev("2026-12-31T12:00:10Z", 3), true},                                         // a new file, still short
		{"", ev("2026-12-31T12:00:10Z", 501), false},                                      // cleared: the numbers go on
		{"", "", false}, // cleared, and nothing written since
	} {
		if p.replaced(c.same, c.newest) != c.want {
			t.Error(c)
		}
	}
	if (Place{}).replaced("", ev("2026-12-31T12:00:10Z", 3)) {
		t.Error("nothing was read yet")
	}
}

func TestMilli(t *testing.T) {
	for in, want := range map[string]string{"2026-12-30T14:57:24Z": "2026-12-30T14:57:24.000", "2026-12-30T14:57:24.5Z": "2026-12-30T14:57:24.500", "": ""} {
		if milli(in) != want {
			t.Error(in, milli(in))
		}
	}
}

func TestStartsOverIsAnEvent(t *testing.T) {
	r := startsOver("A&B/Operational", time.Now())
	var x struct {
		System struct {
			Channel       string
			EventRecordID uint64
		}
	}
	if err := xml.Unmarshal([]byte(r.XML), &x); err != nil || x.System.Channel != "A&B/Operational" || r.After.N != 0 || r.At == "" {
		t.Error(x, err)
	}
}

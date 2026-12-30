package win

import (
	"fmt"
	"reflect"
	"testing"
)

const (
	T1 = "2026-12-30T14:57:24.4480000Z"
	T2 = "2026-12-30T14:57:24.4490000Z"
)

func TestPlaceNeitherLosesNorRepeats(t *testing.T) {
	ev := func(at string, rec int) string {
		return fmt.Sprintf("<Event><System><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID></System><EventData><Data><EventRecordID>99</EventRecordID></Data></EventData></Event>", at, rec)
	}
	p, ok := Place{}.pass(ev(T1, 1))
	a, ok2 := p.pass(ev(T1, 2))
	b, ok3 := p.pass(ev(T1, 3)) // from the same place: must not write into a's list
	if !ok || !ok2 || !ok3 || !reflect.DeepEqual(a.Seen, []uint64{1, 2}) || !reflect.DeepEqual(b.Seen, []uint64{1, 3}) {
		t.Fatal(p, a, b)
	}
	if _, again := a.pass(ev(T1, 1)); again {
		t.Error("read twice")
	}
	if c, ok := a.pass(ev(T2, 1)); !ok || c.T != milli(T2) || len(c.Seen) != 1 {
		t.Error("a cleared log starts counting at 1 again", c)
	}
	if n, ok := a.pass("<Event/>"); ok || n.T != milli(T1) {
		t.Error("an odd event moves the place")
	}
}

// Seen on a real PC: three pieces of one script, written in the same millisecond. Windows
// gives all three again each time, and they were stored again each time.
func TestTheSameMillisecond(t *testing.T) {
	ev := func(at string, rec int) string {
		return fmt.Sprintf("<Event><System><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID></System></Event>", at, rec)
	}
	log := []string{ev("2026-12-30T14:57:24.4483054Z", 19460), ev("2026-12-30T14:57:24.4483301Z", 19461), ev("2026-12-30T14:57:24.4483405Z", 19462)}
	read := func(p Place) (Place, int) {
		n := 0
		for _, e := range log {
			var fresh bool
			if p, fresh = p.pass(e); fresh {
				n++
			}
		}
		return p, n
	}
	p, n := read(Place{})
	if n != 3 {
		t.Fatal("first time", n)
	}
	for range 3 {
		if p, n = read(p); n != 0 {
			t.Fatal("read again", n, p)
		}
	}
	log = append(log, ev("2026-12-30T14:57:24.4489999Z", 19463))
	if p, n = read(p); n != 1 {
		t.Error("another one in that millisecond is lost", n)
	}
	// A place as version 0.9.0 left it: once more at most, then never again.
	old := Place{"2026-12-30T14:57:24.4483405Z", []uint64{19462}}
	if old, n = read(old); n != 3 {
		t.Error(n)
	}
	if _, n = read(old); n != 0 {
		t.Error("an old place keeps repeating")
	}
	if p, fresh := p.pass(ev("2026-12-30T14:57:20.0000000Z", 19464)); !fresh || p.T != "2026-12-30T14:57:24.448" {
		t.Error("an event written late", p, fresh)
	}
	for in, want := range map[string]string{"2026-12-30T14:57:24Z": "2026-12-30T14:57:24.000", "2026-12-30T14:57:24.5Z": "2026-12-30T14:57:24.500", "": ""} {
		if milli(in) != want {
			t.Error(in, milli(in))
		}
	}
}

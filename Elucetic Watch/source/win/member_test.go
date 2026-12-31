package win

import (
	"strings"
	"testing"
)

func TestWithName(t *testing.T) {
	const e = `<Event><System><EventID>4732</EventID></System><EventData><Data Name='MemberName'>-</Data><Data Name='MemberSid'>S-1-5-21-1-2-3-1000</Data></EventData></Event>`
	who := func(sid string) string {
		if sid != "S-1-5-21-1-2-3-1000" {
			t.Error(sid)
		}
		return `a$1<b`
	}
	if s := withName(e, who); !strings.Contains(s, "<Data Name='MemberName'>a$1&lt;b</Data>") {
		t.Error(s)
	}
	for _, s := range []string{strings.Replace(e, "4732", "4624", 1), strings.Replace(e, ">-<", ">CN=x<", 1), strings.Replace(e, "S-1-5-21-1-2-3-1000", "", 1)} {
		if withName(s, who) != s {
			t.Error(s)
		}
	}
	if withName(e, func(string) string { return "" }) != e {
		t.Error("no name")
	}
}

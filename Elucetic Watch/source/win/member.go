package win

import (
	"encoding/xml"
	"regexp"
	"strings"
)

var (
	reGroupEvent = regexp.MustCompile(`<EventID[^>]*>(4728|4732|4756)</EventID>`)
	reNoName     = regexp.MustCompile(`(<Data Name=['"]MemberName['"]>)-(</Data>)`)
	reMemberSid  = regexp.MustCompile(`<Data Name=['"]MemberSid['"]>(S-1-[0-9-]+)</Data>`)
)

// withName puts a name in the events about a new group member. For accounts of the PC
// itself Windows only gives the number, and an alert with a number helps nobody.
func withName(raw string, name func(sid string) string) string {
	if !reGroupEvent.MatchString(raw) || !reNoName.MatchString(raw) {
		return raw
	}
	m := reMemberSid.FindStringSubmatch(raw)
	if m == nil {
		return raw
	}
	n := name(m[1])
	if n == "" {
		return raw
	}
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(n))
	return reNoName.ReplaceAllStringFunc(raw, func(s string) string { return strings.Replace(s, ">-<", ">"+b.String()+"<", 1) })
}

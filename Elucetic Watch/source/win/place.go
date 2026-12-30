// Package win reads Windows from the inside: its event logs, settings, open ports,
// software and health. Watch uses it for this PC and the agent for other ones. It
// only reads, and starts no other program.
package win

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Place is how far a log has been read. Windows compares times by the millisecond
// only, so asking for what came after a time also gives what was written in that same
// millisecond. Seen has all of those that were read.
type Place struct {
	T    string   `json:"t"`    // the millisecond of the newest event read: 2026-12-30T14:57:24.448
	Seen []uint64 `json:"seen"` // the numbers of the events read in it
}

// Raw is one event as Windows writes it, and the place just after it.
type Raw struct {
	XML   string
	At    string // when, as Windows writes it
	After Place
}

var (
	reTime   = regexp.MustCompile(`<TimeCreated SystemTime=['"]([^'"]+)['"]`)
	reRecord = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
)

// pass moves the place past this event. fresh is false for one that was read before.
func (p Place) pass(raw string) (next Place, fresh bool) {
	t, r := reTime.FindStringSubmatch(raw), reRecord.FindStringSubmatch(raw)
	if t == nil || r == nil {
		return p, false
	}
	rec, err := strconv.ParseUint(r[1], 10, 64)
	if err != nil {
		return p, false
	}
	at, was := milli(t[1]), milli(p.T) // places from before 0.9.1 have a longer time
	switch {
	case at > was:
		return Place{at, []uint64{rec}}, true
	case at < was: // written late: it is new, but the place never goes back
		return p, true
	}
	if slices.Contains(p.Seen, rec) {
		return p, false
	}
	return Place{at, append(p.Seen[:len(p.Seen):len(p.Seen)], rec)}, true // a copy: earlier places stay as they are
}

// milli cuts a time to the millisecond: "2026-12-30T14:57:24.448".
func milli(t string) string {
	const n = len("2026-12-30T14:57:24.448")
	t = strings.TrimSuffix(t, "Z")
	if len(t) == len("2026-12-30T14:57:24") {
		t += "."
	}
	for len(t) > 0 && len(t) < n {
		t += "0"
	}
	return t[:min(n, len(t))]
}

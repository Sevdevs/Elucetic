// Package win reads Windows from the inside: its event logs, settings, open ports,
// software and health. Watch uses it for this PC and the agent for other ones. It
// only reads, and starts no other program.
package win

import (
	"encoding/xml"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Place is how far a log has been read. It goes by the numbers Windows gives the events,
// never by their times: a clock that was ahead for a moment, by accident or because
// somebody wants it so, would hide everything until that time comes. Clearing a log
// doesn't restart the numbers; only another log file does (see replaced).
type Place struct {
	N    uint64   `json:"n,omitempty"`    // the number of the newest event read
	T    string   `json:"t"`              // and its time: 2026-12-30T14:57:24.448
	Seen []uint64 `json:"seen,omitempty"` // instead of N, from before 0.18.1
}

func (p Place) upgrade() Place {
	if p.N == 0 && len(p.Seen) > 0 {
		p.N = slices.Max(p.Seen)
	}
	p.Seen = nil
	return p
}

// after is what to ask Windows for. The first time that is one day back.
func (p Place) after() string {
	if p.N == 0 {
		return "TimeCreated[timediff(@SystemTime) <= 86400000]"
	}
	return "(EventRecordID>" + strconv.FormatUint(p.N, 10) + ")"
}

// replaced says that this is another log file than the one the place is in, so that the
// numbers mean nothing. same is the event that has the place's number now, newest the
// last one of the log; both may be empty.
func (p Place) replaced(same, newest string) bool {
	if p.N == 0 {
		return false
	}
	if t := reTime.FindStringSubmatch(same); t != nil {
		return milli(t[1]) != milli(p.T)
	}
	n, ok := number(newest)
	return ok && n < p.N
}

func number(raw string) (uint64, bool) {
	r := reRecord.FindStringSubmatch(raw)
	if r == nil {
		return 0, false
	}
	n, err := strconv.ParseUint(r[1], 10, 64)
	return n, err == nil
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
	t := reTime.FindStringSubmatch(raw)
	n, ok := number(raw)
	if t == nil || !ok || n <= p.N {
		return p, false
	}
	return Place{N: n, T: milli(t[1])}, true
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

// OwnProvider is the name on the one event that Watch writes itself, startsOver.
const OwnProvider = "Elucetic"

// startsOver tells, as an event of the log itself, that the log's file is another one.
// Windows doesn't write that down: deleting the file is how to empty a log in silence.
func startsOver(name string, now time.Time) Raw {
	at := now.UTC().Format("2006-01-02T15:04:05.0000000Z")
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(name))
	return Raw{XML: "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='" + OwnProvider + "'/><EventID>1</EventID><Level>2</Level><TimeCreated SystemTime='" + at + "'/><EventRecordID>0</EventRecordID><Channel>" + b.String() + "</Channel></System></Event>", At: at}
}

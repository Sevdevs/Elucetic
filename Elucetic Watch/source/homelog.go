package main

// Elucetic's own record: who signs in to Elucetic, from which computer, and who tries. An
// attacker who guesses at its sign-in page is an attacker like any other.

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"elucetic-watch/logfile"
)

var (
	reHomeLine = regexp.MustCompile(`^(\S+)  (ok|bad|info|warn) +(.+)$`)
	reHomeFail = regexp.MustCompile(`^Sign-in failed for (.+?)(?: from ([0-9a-fA-F.:]+))?: `)
	reHomeOK   = regexp.MustCompile(`^(.+?) signed in(?: from ([0-9a-fA-F.:]+))?$`)
	reHomeSet  = regexp.MustCompile(`turned (?:on|off) (?:sign-in|two-step sign-in)$|^.+ (?:opened|closed) Elucetic to other computers|gave .+ a new password|changed their password| was refused: `)
)

// parseHome reads one line of it. What only says that an app started or stopped isn't kept.
func parseHome(s string, now time.Time) (e Event, ok bool) {
	m := reHomeLine.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return
	}
	e = Event{T: now, Src: "Elucetic", Kind: kOther, Msg: clean(m[3], maxMsg), F: map[string]string{}}
	if t, err := time.Parse(time.RFC3339, m[1]); err == nil && !t.After(now.Add(5*time.Minute)) && t.After(now.AddDate(0, 0, -30)) {
		e.T = t
	}
	if x := reHomeFail.FindStringSubmatch(m[3]); x != nil {
		e.Kind, e.IP = kLoginFail, ip(x[2])
		if !strings.HasPrefix(x[1], "somebody") { // Elucetic doesn't write down a name that isn't in its list
			e.User = clean(x[1], 200)
		}
		return e, true
	}
	if x := reHomeOK.FindStringSubmatch(m[3]); x != nil {
		e.Kind, e.IP, e.User = kLoginOK, ip(x[2]), clean(x[1], 200)
		return e, true
	}
	return e, reHomeSet.MatchString(m[3])
}

func (h *Hub) watchHome(home string) {
	path := filepath.Join(h.dir, "homeplace.json")
	var places map[string]logfile.Place
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &places)
	}
	for ; ; time.Sleep(2 * time.Second) {
		now := h.readHome(home, places)
		if !maps.Equal(now, places) {
			_ = writeFile(path, now)
		}
		places = now
	}
}

// readHome takes what was added since the places, and says where they are now.
func (h *Hub) readHome(home string, places map[string]logfile.Place) map[string]logfile.Place {
	now, ls, _ := logfile.Read([]string{filepath.Join(home, "logs", "elucetic.log")}, places)
	var evs []Event
	for _, l := range ls {
		if e, ok := parseHome(l.Text, time.Now()); ok {
			evs = append(evs, e)
		}
	}
	if len(evs) > 0 {
		h.Ingest(localID, evs)
	}
	return now
}

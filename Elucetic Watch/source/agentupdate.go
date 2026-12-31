package main

// Updating the agents. Somebody with the right to set up devices asks for it; the agent
// hears of it with its next report and fetches the version that came with this Watch.
// What it takes is decided there, by the signature of the release key (see update).
// One device of each kind goes first. The others follow when it is back.

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"elucetic-watch/update"
)

// AgentSays is what an agent tells about itself with each report.
type AgentSays struct {
	Version string `json:"version"`
	Arch    string `json:"arch"`
	Can     bool   `json:"can"`
	Result  *struct {
		Version string    `json:"version"`
		OK      bool      `json:"ok"`
		Error   string    `json:"error"`
		At      time.Time `json:"at"`
	} `json:"result"`
}

// AgentInfo is what Watch keeps of it. Want is the version somebody asked for.
type AgentInfo struct {
	Version string    `json:"version"`
	Arch    string    `json:"arch"`
	Can     bool      `json:"can"`
	Want    string    `json:"want,omitempty"`
	WantAt  time.Time `json:"want_at"`
	Seen    string    `json:"seen,omitempty"` // the result that is known already
	Error   string    `json:"error,omitempty"`
}

// agentList is the signed list: in the program, with the signature in the program or beside it.
func (h *Hub) agentList() (list, sig []byte, version string, err error) {
	if testList != nil {
		return testList()
	}
	if list, err = dist.ReadFile("dist/" + update.ListFile); err != nil {
		return nil, nil, "", errors.New("this Watch was built without a list of its agents")
	}
	if sig, err = dist.ReadFile("dist/" + update.ListFile + ".sig"); err != nil {
		if sig, err = os.ReadFile(filepath.Join(filepath.Dir(h.dir), update.ListFile+".sig")); err != nil {
			return nil, nil, "", errors.New("the agents of this version aren't signed yet")
		}
	}
	s, err := update.Open(list, sig)
	if err != nil {
		return nil, nil, "", err
	}
	return list, sig, s.Version, nil
}

var testList func() ([]byte, []byte, string, error)

// agentOffer is for the page: which version there is, or why there is none.
func (h *Hub) agentOffer() map[string]any {
	_, _, v, err := h.agentList()
	if err != nil {
		return map[string]any{"version": "", "why": err.Error()}
	}
	return map[string]any{"version": v}
}

// WantUpdate asks for the update of one device, or of all that can have it with id "all".
func (h *Hub) WantUpdate(id string, now time.Time) (int, error) {
	_, _, v, err := h.agentList()
	if err != nil {
		return 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, d := range h.devs {
		if (id == "all" || id == d.ID) && d.Agent != nil && d.Agent.Can && update.Newer(v, d.Agent.Version) {
			d.Agent.Want, d.Agent.WantAt, d.Agent.Error, h.dirty = v, now, "", true
			n++
		}
	}
	if n == 0 {
		return 0, errors.New("there is nothing to update")
	}
	return n, nil
}

// updateFor takes what the agent says about itself, and answers with the version it should fetch, or nothing.
func (h *Hub) updateFor(id string, says *AgentSays, now time.Time) string {
	if says == nil {
		return ""
	}
	_, _, offer, err := h.agentList()
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.devs[id]
	if d == nil {
		return ""
	}
	if d.Agent == nil {
		d.Agent, h.dirty = &AgentInfo{}, true
	}
	a := d.Agent
	if v := clean(says.Version, 20); v != a.Version || says.Can != a.Can {
		a.Version, a.Arch, a.Can, h.dirty = v, clean(says.Arch, 30), says.Can, true
	}
	if a.Want != "" && !update.Newer(a.Want, a.Version) { // it is there
		a.Want, a.Error, h.dirty = "", "", true
	}
	first := true // has none of this kind got the version yet?
	for _, o := range h.devs {
		if o.Agent != nil && o.Agent.Arch == a.Arch && o.Agent.Version == offer {
			first = false
		}
	}
	if r := says.Result; r != nil && r.At.String() != a.Seen {
		if a.Seen, h.dirty = r.At.String(), true; !r.OK && a.Want != "" && r.Version == a.Want {
			why := clean(r.Error, 300)
			a.Want, a.Error = "", why
			for _, o := range h.devs { // a version that fails on the first one doesn't go to the next
				if first && o.Agent != nil && o.Agent.Arch == a.Arch && o.Agent.Want != "" {
					o.Agent.Want, o.Agent.Error = "", "Stopped, because it went wrong on "+d.Name
				}
			}
		}
	}
	if a.Want == "" || err != nil || a.Want != offer || !a.Can {
		return ""
	}
	if first {
		for _, o := range h.devs {
			if o.ID < d.ID && o.Agent != nil && o.Agent.Arch == a.Arch && o.Agent.Want != "" && now.Sub(o.Last) < 2*time.Minute { // that one goes first; one that is off doesn't hold up the rest
				return ""
			}
		}
	}
	return a.Want
}

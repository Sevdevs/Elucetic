package main

// Blocking attackers. Watch only makes the list: which address, on which device, until
// when. The guard on each device (package guard) does the blocking, and only where an
// administrator of that device turned it on. Everything ends by itself.

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"elucetic-watch/guard"
)

// Block is one address that is kept away.
type Block struct {
	IP    string    `json:"ip"`
	Dev   string    `json:"dev"` // empty: everywhere
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`
	Why   string    `json:"why"`
	By    string    `json:"by"`
}

type BlockSet struct {
	On      bool     `json:"on"`      // by itself, after an attack
	Minutes int      `json:"minutes"` // how long
	All     bool     `json:"all"`     // on every device, not only the one that was attacked
	Inside  bool     `json:"inside"`  // also addresses of private networks
	Never   []string `json:"never"`
}

// blockable are the rules that are sure enough about who it is: many tries from one
// address, and not a single line somebody could make up.
var blockable = map[string]bool{"brute-force": true, "elucetic-guess": true, "slow-guess": true, "spray": true, "break-in": true, "web-scan": true}

func (b *BlockSet) minutes() time.Duration {
	if b.Minutes < 1 || b.Minutes > 7*24*60 {
		return time.Hour
	}
	return time.Duration(b.Minutes) * time.Minute
}

// spared: addresses Watch itself knows must stay. The hub is locked.
func (h *Hub) spared(a netip.Addr) string {
	switch {
	case guard.Listed(a, h.set.Block.Never):
		return "it is on the list of addresses to leave alone"
	case guard.Listed(a, guard.Mine()):
		return "it is this PC"
	case h.mapped.lan.Gateway.IsValid() && h.mapped.lan.Gateway.Unmap() == a:
		return "it is your router"
	}
	for _, d := range h.devs {
		if x, err := netip.ParseAddr(d.IP); err == nil && x.Unmap() == a && d.Kind != "demo" {
			return "it is your own device " + d.Name
		}
	}
	return ""
}

// block adds an address, or makes its time longer. The hub is locked.
func (h *Hub) block(ip, dev, why, by string, long time.Duration, now time.Time) error {
	a, err := guard.Address(ip)
	if err != nil {
		return err
	}
	if s := h.spared(a); s != "" {
		return errors.New(a.String() + " isn't blocked: " + s)
	}
	h.blocks = slices.DeleteFunc(h.blocks, func(b Block) bool { return !b.Until.After(now) })
	b := Block{IP: a.String(), Dev: dev, From: now, Until: now.Add(min(max(long, time.Minute), guard.Longest)), Why: clean(why, 200), By: by}
	h.dirty = true
	for i := range h.blocks {
		if x := &h.blocks[i]; x.IP == b.IP && (x.Dev == dev || x.Dev == "") {
			if b.Until.After(x.Until) {
				x.Until = b.Until
			}
			return nil
		}
	}
	if len(h.blocks) >= guard.Most {
		return fmt.Errorf("there are %d blocks already: take some away first", guard.Most)
	}
	h.blocks = append(h.blocks, b)
	e := Event{T: now, Dev: dev, Src: "Watch", Kind: kConfig, IP: b.IP, Msg: fmt.Sprintf("%s blocked until %s: %s", b.IP, b.Until.Local().Format("2 Jan 15:04"), b.Why), F: map[string]string{"by": by}}
	if dev == "" {
		e.Dev = localID
	}
	h.store.Add(&e)
	return nil
}

// reflex blocks the address behind a new alert, when that is switched on. The hub is locked.
func (h *Hub) reflex(a *Alert, always time.Duration) {
	s := &h.set.Block
	d := h.devs[a.Dev]
	if d == nil || d.Kind == "demo" || len(a.Events) == 0 {
		return
	}
	// Syslog has no proof of who sent it: anybody could have an address blocked by making up lines.
	if d.Kind == "syslog" {
		return
	}
	e := a.Events[len(a.Events)-1]
	ip, err := netip.ParseAddr(e.IP)
	if err != nil || ip.Unmap().IsPrivate() && !s.Inside {
		return
	}
	long := always
	if long == 0 {
		if !s.On || !blockable[a.Rule] {
			return
		}
		long = s.minutes()
	}
	dev := a.Dev
	if s.All {
		dev = ""
	}
	if err := h.block(e.IP, dev, a.Title, "Elucetic Watch", long, time.Now()); err == nil {
		a.Note = strings.TrimSpace(a.Note + "\n" + e.IP + " was blocked by itself.")
	}
}

func (h *Hub) Unblock(ip, dev, by string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := len(h.blocks)
	h.blocks = slices.DeleteFunc(h.blocks, func(b Block) bool { return b.IP == ip && b.Dev == dev })
	if len(h.blocks) == n {
		return errors.New("it isn't blocked any more")
	}
	h.dirty = true
	return nil
}

// blocksFor is the list for one device.
func (h *Hub) blocksFor(dev string, now time.Time) []guard.Entry {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []guard.Entry{}
	for _, b := range h.blocks {
		if a, err := netip.ParseAddr(b.IP); err == nil && (b.Dev == "" || b.Dev == dev) && b.Until.After(now) && h.spared(a) == "" {
			out = append(out, guard.Entry{IP: b.IP, Until: b.Until})
		}
	}
	return out
}

// localBlocks writes the list for the guard on this PC.
func (h *Hub) localBlocks(was *string) {
	l := h.blocksFor(localID, time.Now())
	if k := fmt.Sprint(l); k != *was {
		if writeFile(filepath.Join(h.dir, "blocks.json"), l) == nil {
			*was = k
		}
	}
}

func (h *Hub) SetBlocking(q map[string]string) error {
	n := 0
	if _, err := fmt.Sscan(q["minutes"], &n); err != nil || n < 1 || n > 7*24*60 {
		return errors.New("choose how long")
	}
	never := []string{}
	for _, s := range strings.FieldsFunc(q["never"], func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == ';' || r == '\r' }) {
		_, e1 := netip.ParseAddr(s)
		_, e2 := netip.ParsePrefix(s)
		if e1 != nil && e2 != nil {
			return errors.New(clean(s, 60) + " is no address, such as 192.168.1.5, or network, such as 192.168.1.0/24")
		}
		never = append(never, s)
	}
	if len(never) > 200 {
		return errors.New("200 at most")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.set.Block, h.dirty = BlockSet{On: q["on"] == "yes", Minutes: n, All: q["all"] == "yes", Inside: q["inside"] == "yes", Never: never}, true
	return nil
}

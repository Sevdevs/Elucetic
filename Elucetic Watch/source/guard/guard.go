// Package guard keeps chosen addresses away from a computer for a while. It is the only
// part of Elucetic that changes anything on a device, so it is a program of its own that
// an administrator of that computer turns on, and it can do nothing else: it reads a list
// of addresses with an end time, and puts them in the system's own firewall.
package guard

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

type Entry struct {
	IP    string    `json:"ip"`
	Until time.Time `json:"until"`
}

const (
	Most    = 1000
	Longest = 7 * 24 * time.Hour
)

// Address gives the address as it goes into the firewall, or an error when it is one
// that must never be blocked anywhere.
func Address(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return a, errors.New("this isn't an address")
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == netip.MustParseAddr("255.255.255.255") {
		return a, errors.New("this address belongs to the computer or the network itself")
	}
	return a, nil
}

// Pick gives the entries that count now: real addresses, not over, not too far ahead,
// and none that never says to leave alone.
func Pick(l []Entry, never []string, now time.Time) (out []Entry) {
	best := map[netip.Addr]time.Time{}
	for _, e := range l {
		a, err := Address(e.IP)
		if err != nil || !e.Until.After(now) || Listed(a, never) {
			continue
		}
		if e.Until.Sub(now) > Longest {
			e.Until = now.Add(Longest)
		}
		if e.Until.After(best[a]) {
			best[a] = e.Until
		}
	}
	for a, t := range best {
		out = append(out, Entry{a.String(), t})
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.IP, b.IP) })
	if len(out) > Most {
		out = out[:Most]
	}
	return
}

// Listed: is it one of these addresses or networks?
func Listed(a netip.Addr, l []string) bool {
	for _, s := range l {
		if p, err := netip.ParsePrefix(s); err == nil && p.Masked().Contains(a) {
			return true
		}
		if x, err := netip.ParseAddr(s); err == nil && x.Unmap() == a {
			return true
		}
	}
	return false
}

// Mine are this computer's own addresses.
func Mine() (out []string) {
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap().WithZone("").String())
		}
	}
	return
}

// Firewall puts the list in place instead of the one before. An empty list takes everything away.
type Firewall func(l []Entry, now time.Time) error

// State is what the guard writes beside the list, for the page.
type State struct {
	At    time.Time `json:"at"`
	Count int       `json:"count"`
	IPs   []string  `json:"ips"`
	Error string    `json:"error,omitempty"`
}

// Step reads the list and puts it in place when it changed. A list that can't be read
// changes nothing; one that is gone or old means nobody asks for anything any more.
func Step(list string, never []string, last *string, put Firewall, now time.Time) (st State, err error) {
	var l []Entry
	if x, e := os.Lstat(list); e == nil && !x.Mode().IsRegular() { // the agent may write there, and this part has more rights than the agent
		return st, errors.New("the list is no ordinary file")
	}
	b, err := os.ReadFile(list)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return st, err
	default:
		if len(b) > 1<<20 {
			return st, errors.New("the list is too long")
		}
		if err := json.Unmarshal(b, &l); err != nil {
			return st, err
		}
	}
	l = Pick(l, append(Mine(), never...), now)
	k, _ := json.Marshal(l)
	st = State{At: now, Count: len(l), IPs: []string{}}
	for _, e := range l {
		st.IPs = append(st.IPs, e.IP)
	}
	if string(k) == *last {
		return st, nil
	}
	if err := put(l, now); err != nil {
		return State{At: now, Error: err.Error(), IPs: []string{}}, err
	}
	*last = string(k)
	return st, nil
}

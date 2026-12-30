package main

// The network map: which devices are on this PC's own network. It asks every
// address on the network "who has this address?" (ARP), the question computers ask
// each other all day. It tries no ports and no passwords. Even so it only runs on
// networks the user said are theirs, because on someone else's network (a school,
// a workplace, a hotel) looking around may not be allowed.

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// makers.txt.gz: who makes a network card, by the first half of its address. From
// the IEEE's public list, by way of the oui-data package (makers-LICENSE.txt).
//
//go:embed makers.txt.gz
var makersGz []byte

var makers = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	z, err := gzip.NewReader(bytes.NewReader(makersGz))
	if err != nil {
		return m
	}
	b, _ := io.ReadAll(z)
	for _, l := range strings.Split(string(b), "\n") {
		if len(l) > 6 {
			m[l[:6]] = l[6:]
		}
	}
	return m
})

// maker names a card's maker. Phones and new laptops often use a made-up address
// that changes per network; those have the "locally administered" bit set.
func maker(mac net.HardwareAddr) (name string, hidden bool) {
	if len(mac) != 6 {
		return "", false
	}
	if mac[0]&2 != 0 {
		return "", true
	}
	return makers()[strings.ToUpper(strings.ReplaceAll(mac[:3].String(), ":", ""))], false
}

type LAN struct {
	IP      netip.Addr
	Net     netip.Prefix
	Gateway netip.Addr
	MAC     net.HardwareAddr
}

type Host struct {
	MAC    string    `json:"mac"`
	IP     string    `json:"ip"`
	Name   string    `json:"name,omitempty"`  // what it calls itself
	Given  string    `json:"given,omitempty"` // what the user calls it
	Maker  string    `json:"maker,omitempty"`
	Hidden bool      `json:"hidden,omitempty"` // uses a made-up address
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	New    bool      `json:"new,omitempty"` // joined after the first look, not confirmed yet
}

// Network is known by its router's hardware address: the same 192.168.1.x
// numbers are used in millions of places.
type Network struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	Gateway string           `json:"gateway"`
	Range   string           `json:"range"`
	Looked  time.Time        `json:"looked"` // the last complete look
	Hosts   map[string]*Host `json:"hosts"`
}

type mapState struct {
	lan     LAN
	id      string // the network this PC is on now
	busy    bool
	problem string
	wake    chan bool
	warned  time.Time
}

const lookEvery = 5 * time.Minute

func (h *Hub) network(id string) *Network {
	for _, n := range h.nets {
		if n.ID == id {
			return n
		}
	}
	return nil
}

func (h *Hub) mapLoop() {
	h.mu.Lock()
	h.mapped.wake = make(chan bool, 1)
	wake := h.mapped.wake
	h.mu.Unlock()
	for {
		h.look(false)
		select {
		case <-wake:
			h.look(true)
		case <-time.After(time.Minute):
		}
	}
}

// look finds out which network this is and, if it is the user's, who is on it.
func (h *Hub) look(now bool) {
	set := func(f func(*mapState)) { h.mu.Lock(); f(&h.mapped); h.mu.Unlock() }
	l, err := findLAN()
	if err != nil {
		set(func(m *mapState) { m.id, m.problem = "", err.Error() })
		return
	}
	gw, ok := askARP(l, l.Gateway)
	if !ok {
		set(func(m *mapState) { m.lan, m.id, m.problem = l, "", "The router doesn't answer" })
		return
	}
	id := gw.String()
	if h.impersonated(l, id) {
		return
	}
	h.mu.Lock()
	h.mapped.lan, h.mapped.id, h.mapped.problem = l, id, ""
	n := h.network(id)
	if n == nil || (!now && time.Since(n.Looked) < lookEvery) {
		h.mu.Unlock()
		return
	}
	h.mapped.busy = true
	h.mu.Unlock()
	found := sweep(l)
	h.found(l, id, found, time.Now())
	set(func(m *mapState) { m.busy = false })
}

// impersonated: the network looks like a known one, but the router's address now
// belongs to a device that was already on it as something else.
func (h *Hub) impersonated(l LAN, id string) bool {
	h.mu.Lock()
	var who *Host
	for _, n := range h.nets {
		if n.ID != id && n.Gateway == l.Gateway.String() && n.Range == l.Net.String() && h.network(id) == nil {
			if x := n.Hosts[id]; x != nil && x.IP != n.Gateway {
				c := *x
				who = &c
			}
		}
	}
	again := time.Since(h.mapped.warned) > 15*time.Minute
	if who != nil && again {
		h.mapped.warned = time.Now()
	}
	h.mu.Unlock()
	if who == nil || !again {
		return who != nil
	}
	h.Ingest(localID, []Event{{T: time.Now(), Src: "Map", Kind: kGateway, IP: who.IP, Msg: hostLabel(who) + " is answering as your router (" + l.Gateway.String() + ")", F: map[string]string{"mac": id}}})
	return true
}

func hostLabel(x *Host) string {
	switch {
	case x.Given != "":
		return x.Given
	case x.Name != "":
		return x.Name
	case x.Maker != "":
		return x.Maker + " device"
	case x.Hidden:
		return "A phone or laptop with a hidden address"
	}
	return "An unknown device"
}

type answer struct {
	ip   netip.Addr
	mac  net.HardwareAddr
	name string
}

func (h *Hub) found(l LAN, id string, as []answer, now time.Time) {
	h.mu.Lock()
	n := h.network(id)
	if n == nil {
		h.mu.Unlock()
		return
	}
	first := n.Looked.IsZero()
	n.Gateway, n.Range = l.Gateway.String(), l.Net.String()
	var evs []Event
	for _, a := range as {
		mac := a.mac.String()
		x := n.Hosts[mac]
		if x == nil {
			if len(n.Hosts) >= 2000 {
				continue
			}
			x = &Host{MAC: mac, First: now, New: !first}
			x.Maker, x.Hidden = maker(a.mac)
			n.Hosts[mac] = x
			x.IP, x.Name = a.ip.String(), clean(a.name, 60)
			if !first {
				evs = append(evs, Event{T: now, Src: "Map", Kind: kNewDev, IP: x.IP, Msg: hostLabel(x) + " joined the network at " + x.IP, F: map[string]string{"mac": mac}})
			}
		}
		x.IP, x.Last = a.ip.String(), now
		if a.name != "" {
			x.Name = clean(a.name, 60)
		}
	}
	for k, x := range n.Hosts { // visitors who never came back
		if x.Given == "" && now.Sub(x.Last) > 60*24*time.Hour {
			delete(n.Hosts, k)
		}
	}
	n.Looked, h.dirty = now, true
	h.mu.Unlock()
	if len(evs) > 0 {
		h.Ingest(localID, evs)
	}
}

func (h *Hub) AllowNetwork(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.mapped.id == "" {
		return errors.New("this PC isn't on a network right now")
	}
	if h.network(h.mapped.id) == nil {
		if name = clean(name, 60); name == "" {
			name = "My network"
		}
		h.nets = append(h.nets, &Network{ID: h.mapped.id, Name: name, Hosts: map[string]*Host{}})
		h.dirty = true
	}
	h.wakeMap()
	return nil
}

func (h *Hub) wakeMap() {
	select {
	case h.mapped.wake <- true:
	default:
	}
}

func (h *Hub) ScanNow() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.network(h.mapped.id) == nil {
		return errors.New("first say that this network is yours")
	}
	if !h.mapped.busy {
		h.wakeMap()
	}
	return nil
}

func (h *Hub) ForgetNetwork(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	keep := h.nets[:0:0]
	for _, n := range h.nets {
		if n.ID != id {
			keep = append(keep, n)
		}
	}
	h.nets, h.dirty = keep, true
}

// NameHost records that the user knows a device, and closes the alert about it.
func (h *Hub) NameHost(id, mac, name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.network(id)
	if n == nil || n.Hosts[mac] == nil {
		return errors.New("that device is no longer on the map")
	}
	x := n.Hosts[mac]
	x.Given, x.New, h.dirty = clean(name, 60), false, true
	for _, a := range h.alerts {
		if a.Rule == "new-device" && a.Key == mac && a.Status == "open" {
			a.Status, a.Reason, a.Closed, h.open = "closed", "expected", time.Now(), nil
		}
	}
	return nil
}

// Map is what the page shows.
func (h *Hub) Map() any {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := &h.mapped
	type host struct {
		Host
		Label   string `json:"label"`
		Role    string `json:"role,omitempty"` // router, this
		Online  bool   `json:"online"`
		Watched string `json:"watched,omitempty"` // the device in Watch with the same address
	}
	out := map[string]any{"here": m.id != "", "busy": m.busy, "problem": m.problem, "nets": len(h.nets)}
	if m.id == "" {
		return out
	}
	out["gateway"], out["range"] = m.lan.Gateway.String(), m.lan.Net.String()
	n := h.network(m.id)
	if n == nil {
		return out
	}
	hosts := []host{}
	for _, x := range n.Hosts {
		v := host{Host: *x, Label: hostLabel(x), Online: !n.Looked.IsZero() && n.Looked.Sub(x.Last) < 3*lookEvery}
		if x.MAC == n.ID {
			v.Role = "router"
			if x.Given == "" {
				v.Label = "Router"
			}
		} else if x.MAC == m.lan.MAC.String() {
			v.Role, v.Watched = "this", localID
			if x.Given == "" {
				v.Label = "This PC"
			}
		}
		for _, d := range h.devs {
			if d.IP == x.IP && d.Kind != "demo" && d.Kind != "local" && v.Role != "this" {
				v.Watched = d.ID
			}
		}
		hosts = append(hosts, v)
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, _ := netip.ParseAddr(hosts[i].IP)
		b, _ := netip.ParseAddr(hosts[j].IP)
		if a != b {
			return a.Less(b)
		}
		return hosts[i].MAC < hosts[j].MAC
	})
	out["net"] = map[string]any{"id": n.ID, "name": n.Name, "looked": n.Looked, "hosts": hosts}
	return out
}

// ---- looking -------------------------------------------------------------------

// sweep asks every address on the network, twice for the ones that stay quiet.
func sweep(l LAN) []answer {
	r := l.Net
	if r.Bits() < 23 { // a very large network: only the part this PC is in
		r = netip.PrefixFrom(l.IP, 24).Masked()
	}
	var mu sync.Mutex
	got := map[netip.Addr]answer{l.IP: {ip: l.IP, mac: l.MAC}}
	for round := 0; round < 2; round++ {
		var wg sync.WaitGroup
		slots := make(chan bool, 48)
		for a := r.Addr().Next(); r.Contains(a) && r.Contains(a.Next()); a = a.Next() {
			mu.Lock()
			_, have := got[a]
			mu.Unlock()
			if have {
				continue
			}
			wg.Add(1)
			slots <- true
			go func() {
				defer func() { <-slots; wg.Done() }()
				if mac, ok := askARP(l, a); ok {
					mu.Lock()
					got[a] = answer{ip: a, mac: mac}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}
	out := make([]answer, 0, len(got))
	for _, x := range got {
		out = append(out, x)
	}
	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		go func() { defer wg.Done(); out[i].name = askName(out[i].ip) }()
	}
	wg.Wait()
	return out
}

// askName asks the router's name service, then the device itself (NetBIOS, which
// Windows PCs, NAS boxes and many printers answer).
func askName(a netip.Addr) string {
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if ns, err := net.DefaultResolver.LookupAddr(ctx, a.String()); err == nil && len(ns) > 0 {
		if n, _, _ := strings.Cut(ns[0], "."); n != "" && !strings.HasPrefix(n, strings.ReplaceAll(a.String(), ".", "-")) {
			return n
		}
	}
	c, err := net.Dial("udp", net.JoinHostPort(a.String(), "137"))
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	q := append([]byte{0x45, 0x4c, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32}, "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"...)
	if _, err := c.Write(append(q, 0, 0, 0x21, 0, 1)); err != nil {
		return ""
	}
	b := make([]byte, 1500)
	n, err := c.Read(b)
	if err != nil {
		return ""
	}
	return readNetBIOS(b[:n])
}

// readNetBIOS finds the computer's name in a node status answer.
func readNetBIOS(b []byte) string {
	const at = 12 + 34 + 10
	if len(b) <= at || b[0] != 0x45 || b[1] != 0x4c {
		return ""
	}
	for i, n := 0, int(b[at]); i < n; i++ {
		e := at + 1 + i*18
		if len(b) < e+18 {
			return ""
		}
		if b[e+15] == 0 && b[e+16]&0x80 == 0 { // a computer, not a workgroup
			return strings.TrimSpace(string(b[e : e+15]))
		}
	}
	return ""
}

// pickLAN chooses this PC's real network card from the default routes, best first.
func pickLAN(routes []route) (LAN, error) {
	for _, r := range routes {
		i, err := net.InterfaceByIndex(r.index)
		if err != nil || i.Flags&net.FlagUp == 0 || len(i.HardwareAddr) != 6 || virtualCard(i.Name) {
			continue // a VPN or a virtual machine's network
		}
		as, _ := i.Addrs()
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || !p.Contains(r.gateway) || !p.Addr().IsPrivate() || p.Bits() > 30 {
				continue
			}
			return LAN{IP: p.Addr(), Net: p.Masked(), Gateway: r.gateway, MAC: i.HardwareAddr}, nil
		}
	}
	return LAN{}, errors.New("This PC isn't connected to a local network")
}

type route struct {
	gateway netip.Addr
	index   int
	metric  uint32
}

func virtualCard(name string) bool {
	n := strings.ToLower(name)
	for _, v := range []string{"vethernet", "wsl", "docker", "virtualbox", "vmware", "vmnet", "tailscale", "zerotier", "wireguard", "openvpn", "vpn", "tun", "veth", "br-"} {
		if strings.Contains(n, v) {
			return true
		}
	}
	return false
}

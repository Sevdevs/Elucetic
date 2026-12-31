package main

// What Watch can say about an address on its own network, to somebody who looks at an
// alert. A router or a Wi-Fi mesh that makes a network of its own hides everything behind
// it: what those devices do seems to come from the router.

import (
	"net/netip"
	"strings"
	"time"
)

// routerMakers make routers, Wi-Fi mesh and access points, as they are called in the list of makers.
var routerMakers = []string{"tp-link", "netgear", "asustek", "ubiquiti", "eero", "linksys", "belkin", "d-link", "tenda", "huawei", "zte", "mikrotik", "routerboard", "cisco", "aruba", "avm ", "ruijie", "zyxel", "technicolor", "sagemcom", "arcadyan", "draytek", "ruckus", "mercusys", "amazon", "google", "xiaomi", "nokia", "fiberhome", "mercury", "totolink", "sercomm", "vantiva"}

type addressOwner struct {
	IP     string `json:"ip"`
	Name   string `json:"name,omitempty"`
	Maker  string `json:"maker,omitempty"`
	Router bool   `json:"router"` // its maker makes routers
}

func madeByRouterMaker(m string) bool {
	m = strings.ToLower(m) + " "
	for _, r := range routerMakers {
		if strings.HasPrefix(m, r) {
			return true
		}
	}
	return false
}

// aboutIP is about an address on the network this PC is on; nil when nothing is known.
func (h *Hub) aboutIP(s string) *addressOwner {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Unmap().Is4() || !a.Unmap().IsPrivate() {
		return nil
	}
	a = a.Unmap()
	out := &addressOwner{IP: a.String()}
	h.mu.Lock()
	for _, n := range h.nets {
		for _, x := range n.Hosts {
			if x.IP == out.IP && time.Since(x.Last) < 24*time.Hour {
				out.Name, out.Maker = cmpOr(x.Given, x.Name), x.Maker
			}
		}
	}
	h.mu.Unlock()
	if out.Maker == "" {
		got := make(chan string, 1)
		go func() {
			if l, err := findLAN(); err == nil && l.Net.Contains(a) && a != l.IP {
				if mac, ok := askARP(l, a); ok {
					m, _ := maker(mac)
					got <- m
					return
				}
			}
			got <- ""
		}()
		select {
		case out.Maker = <-got:
		case <-time.After(1500 * time.Millisecond):
		}
	}
	if out.Name == "" && out.Maker == "" {
		return nil
	}
	out.Maker = clean(out.Maker, 80)
	out.Router = madeByRouterMaker(out.Maker)
	return out
}

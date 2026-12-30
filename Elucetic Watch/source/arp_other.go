//go:build !windows

package main

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// askARP sends an empty message, which makes Linux ask, and reads its answer list.
func askARP(l LAN, a netip.Addr) (net.HardwareAddr, bool) {
	if c, err := net.Dial("udp", net.JoinHostPort(a.String(), "9")); err == nil {
		_, _ = c.Write([]byte{0})
		c.Close()
	}
	for i := 0; i < 10; i++ {
		b, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			return nil, false
		}
		for _, r := range strings.Split(string(b), "\n") {
			if f := strings.Fields(r); len(f) > 3 && f[0] == a.String() && f[3] != "00:00:00:00:00:00" {
				m, err := net.ParseMAC(f[3])
				return m, err == nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, false
}

func findLAN() (LAN, error) {
	var rs []route
	b, _ := os.ReadFile("/proc/net/route")
	for _, r := range strings.Split(string(b), "\n") {
		f := strings.Fields(r)
		if len(f) < 8 || f[1] != "00000000" {
			continue
		}
		g, err := hex.DecodeString(f[2])
		i, err2 := net.InterfaceByName(f[0])
		if err == nil && err2 == nil && len(g) == 4 {
			var a [4]byte
			binary.LittleEndian.PutUint32(a[:], binary.BigEndian.Uint32(g))
			rs = append(rs, route{gateway: netip.AddrFrom4(a), index: i.Index})
		}
	}
	return pickLAN(rs)
}

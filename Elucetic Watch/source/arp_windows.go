//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"syscall"
	"unsafe"
)

var (
	iphlp     = syscall.NewLazyDLL("iphlpapi.dll")
	sendARP   = iphlp.NewProc("SendARP")
	routeList = iphlp.NewProc("GetIpForwardTable")
)

// askARP asks who has an address. Windows waits a few seconds for an answer.
func askARP(l LAN, a netip.Addr) (net.HardwareAddr, bool) {
	to, from := a.As4(), l.IP.As4()
	var mac [8]byte
	n := uint32(6)
	r, _, _ := sendARP.Call(uintptr(binary.LittleEndian.Uint32(to[:])), uintptr(binary.LittleEndian.Uint32(from[:])), uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	m := net.HardwareAddr(append([]byte(nil), mac[:6]...))
	return m, r == 0 && n == 6 && m.String() != "00:00:00:00:00:00" && m.String() != "ff:ff:ff:ff:ff:ff"
}

func findLAN() (LAN, error) {
	size := uint32(64 << 10)
	var b []byte
	for i := 0; ; i++ {
		b = make([]byte, size)
		r, _, _ := routeList.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0)
		if r == 0 {
			break
		}
		if syscall.Errno(r) != syscall.ERROR_INSUFFICIENT_BUFFER || i > 3 {
			return LAN{}, errors.New("Windows didn't say which network this is")
		}
	}
	u32 := binary.LittleEndian.Uint32
	var rs []route
	for i := 0; i < int(u32(b)) && 4+(i+1)*56 <= len(b); i++ { // MIB_IPFORWARDROW: 14 numbers
		r := b[4+i*56:]
		if u32(r) == 0 && u32(r[4:]) == 0 { // the default route
			rs = append(rs, route{gateway: netip.AddrFrom4([4]byte(r[12:16])), index: int(u32(r[16:])), metric: u32(r[36:])})
		}
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].metric < rs[j].metric })
	return pickLAN(rs)
}

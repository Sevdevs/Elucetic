package win

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"unsafe"
)

type tcpRow struct {
	state, pid uint32
	here, to   netip.AddrPort
}

// tcpRows asks Windows for a table of TCP: class 3 has the open ports, 5 has everything.
func tcpRows(class uintptr) (out []tcpRow) {
	for _, f := range []struct{ af, row, state, addr, port, raddr, rport, pid, size int }{{2, 24, 0, 4, 8, 12, 16, 20, 4}, {23, 56, 48, 0, 20, 24, 44, 52, 16}} {
		size := uint32(64 << 10)
		var b []byte
		for try := 0; ; try++ {
			b = make([]byte, size)
			r, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(f.af), class, 0)
			if r == 0 {
				break
			}
			if syscall.Errno(r) != errSmallBuffer || try == 5 {
				b = nil
				break
			}
			size += 4096 // it may grow in between
		}
		if len(b) < 4 {
			continue
		}
		at := func(r []byte, a, p int) netip.AddrPort {
			x, _ := netip.AddrFromSlice(r[a : a+f.size])
			return netip.AddrPortFrom(x.Unmap(), binary.BigEndian.Uint16(r[p:]))
		}
		n := int(binary.LittleEndian.Uint32(b))
		for i := 0; i < n && 4+(i+1)*f.row <= len(b); i++ {
			r := b[4+i*f.row:]
			out = append(out, tcpRow{state: binary.LittleEndian.Uint32(r[f.state:]), pid: binary.LittleEndian.Uint32(r[f.pid:]), here: at(r, f.addr, f.port), to: at(r, f.raddr, f.rport)})
		}
	}
	return
}

// Connections lists what this PC is connected to now, and what it was two minutes ago
// or less: Windows remembers those for a while.
func Connections() (out []Conn) {
	const listen, timeWait = 2, 11
	rows, names := tcpRows(5), running()
	open := map[uint16]bool{}
	for _, r := range rows {
		if r.state == listen {
			open[r.here.Port()] = true
		}
	}
	for _, r := range rows {
		if r.state == listen || !r.to.Addr().IsValid() || r.to.Addr().IsUnspecified() || r.to.Addr().IsLoopback() {
			continue
		}
		c := Conn{To: r.to.Addr().WithZone("").String(), Port: int(r.to.Port()), In: open[r.here.Port()], Closed: r.state == timeWait}
		if c.In {
			c.Port = int(r.here.Port())
		}
		if r.pid != 0 {
			c.Prog = names[r.pid]
		}
		out = append(out, c)
	}
	return
}

var cacheTable = syscall.NewLazyDLL("dnsapi.dll").NewProc("DnsGetCacheDataTable")

type cacheEntry struct {
	next *cacheEntry
	name *uint16
	kind uint16
	size uint16
	flag uint32
}

// LookedUp lists the names in Windows' memory of names it looked up. Windows has no
// official way to ask, and what it gives is never given back: only call this in a
// program that ends after a while.
func LookedUp() (out []string, err error) {
	if err := cacheTable.Find(); err != nil {
		return nil, errors.New("this Windows doesn't tell which names were looked up")
	}
	var first cacheEntry
	if r, _, _ := cacheTable.Call(uintptr(unsafe.Pointer(&first))); r == 0 {
		return nil, nil // the memory is empty
	}
	for e, n := first.next, 0; e != nil && n < 20000; e, n = e.next, n+1 {
		if e.name != nil {
			out = append(out, syscall.UTF16ToString(unsafe.Slice(e.name, wideLen(e.name))))
		}
	}
	return
}

func wideLen(p *uint16) (n int) {
	for ; n < 256 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0; n++ {
	}
	return
}

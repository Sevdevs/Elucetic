package win

// The event logs, through wevtapi.dll. Most are open to any user; the Security log
// is only for administrators and the "Event Log Readers" group.

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	wevt      = syscall.NewLazyDLL("wevtapi.dll")
	evtQuery  = wevt.NewProc("EvtQuery")
	evtNext   = wevt.NewProc("EvtNext")
	evtRender = wevt.NewProc("EvtRender")
	evtClose  = wevt.NewProc("EvtClose")
	k32       = syscall.NewLazyDLL("kernel32.dll")
	sysTimes  = k32.NewProc("GetSystemTimes")
	memStatus = k32.NewProc("GlobalMemoryStatusEx")
	diskFree  = k32.NewProc("GetDiskFreeSpaceExW")
	uptimeMs  = k32.NewProc("GetTickCount64")
)

const (
	errNoMore       = syscall.Errno(259)
	ErrAccessDenied = syscall.Errno(5)
	ErrNoChannel    = syscall.Errno(15007)
	errSmallBuffer  = syscall.Errno(122)
)

const (
	mostEvents = 2000
	mostText   = 8 << 20
)

// Read returns the events after the place, oldest first. more: there may be others waiting.
func Read(name, pick string, p Place) (out []Raw, more bool, err error) {
	after := "TimeCreated[timediff(@SystemTime) <= 86400000]" // the first time: one day back
	if p.T != "" {
		after = "TimeCreated[@SystemTime>='" + milli(p.T) + "Z']"
	}
	ch, _ := syscall.UTF16PtrFromString(name)
	q, _ := syscall.UTF16PtrFromString("*[System[" + pick + " and " + after + "]]")
	h, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), 0x1|0x100) // a log's name; oldest first
	if h == 0 {
		return nil, false, err
	}
	defer evtClose.Call(h)
	buf, size := make([]uint16, 32<<10), 0
	for {
		var hs [50]uintptr
		var n uint32
		ok, _, err := evtNext.Call(h, uintptr(len(hs)), uintptr(unsafe.Pointer(&hs[0])), 5000, 0, uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			if errors.Is(err, errNoMore) {
				return out, false, nil
			}
			return out, false, err
		}
		for _, ev := range hs[:n] {
			raw, err := render(ev, &buf)
			evtClose.Call(ev)
			if err != nil {
				continue
			}
			var fresh bool
			if p, fresh = p.pass(raw); fresh {
				out = append(out, Raw{raw, reTime.FindStringSubmatch(raw)[1], p})
				size += len(raw)
			}
		}
		if len(out) >= mostEvents || size >= mostText {
			return out, true, nil
		}
	}
}

func render(ev uintptr, buf *[]uint16) (string, error) {
	for {
		var used, props uint32
		ok, _, err := evtRender.Call(0, ev, 1, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if ok != 0 {
			return syscall.UTF16ToString((*buf)[:used/2]), nil
		}
		if !errors.Is(err, errSmallBuffer) || used > 8<<20 {
			return "", err
		}
		*buf = make([]uint16, used/2+1)
	}
}

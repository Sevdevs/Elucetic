package win

// The event logs, through wevtapi.dll. Most are open to any user; the Security log
// is only for administrators and the "Event Log Readers" group.

import (
	"errors"
	"strconv"
	"sync"
	"syscall"
	"time"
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

var (
	knownMu sync.Mutex
	known   = map[string]bool{} // logs of which this run has seen that they are still the same file
	told    = map[string]time.Time{}
)

func nameOf(sid string) string {
	s, err := syscall.StringToSid(sid)
	if err != nil {
		return ""
	}
	name, _, _, err := s.LookupAccount("")
	if err != nil {
		return ""
	}
	return name
}

// single gives one event, or nothing. how: 0x100 oldest first, 0x200 newest first.
func single(name, query string, how uintptr) string {
	ch, _ := syscall.UTF16PtrFromString(name)
	q, _ := syscall.UTF16PtrFromString(query)
	h, _, _ := evtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), 1|how)
	if h == 0 {
		return ""
	}
	defer evtClose.Call(h)
	var ev uintptr
	var n uint32
	if ok, _, _ := evtNext.Call(h, 1, uintptr(unsafe.Pointer(&ev)), 5000, 0, uintptr(unsafe.Pointer(&n))); ok == 0 || n == 0 {
		return ""
	}
	defer evtClose.Call(ev)
	buf := make([]uint16, 32<<10)
	raw, _ := render(ev, &buf)
	return raw
}

// Read returns the events after the place, oldest first. more: there may be others waiting.
func Read(name, pick string, p Place) (out []Raw, more bool, err error) {
	p = p.upgrade()
	knownMu.Lock()
	sure := known[name+pick]
	knownMu.Unlock()
	defer func() {
		knownMu.Lock()
		known[name+pick] = err == nil // after an error the log service may have restarted
		knownMu.Unlock()
	}()
	fresh := func() ([]Raw, bool, error) { // the log starts over: say so, and read what is in it now
		out, more, err := read(name, pick, Place{})
		if knownMu.Lock(); time.Since(told[name]) > time.Hour { // a log can be here more than once
			told[name] = time.Now()
			s := startsOver(name, time.Now())
			if len(out) > 0 {
				s.After = out[len(out)-1].After // whichever comes last, the place is the same
			}
			out = append([]Raw{s}, out...)
		}
		knownMu.Unlock()
		return out, more, err
	}
	if p.N != 0 && !sure && p.replaced(single(name, "*[System[(EventRecordID="+strconv.FormatUint(p.N, 10)+")]]", 0x100), single(name, "*", 0x200)) {
		return fresh()
	}
	out, more, err = read(name, pick, p)
	if err == nil && len(out) == 0 && p.replaced("", single(name, "*", 0x200)) {
		return fresh()
	}
	return out, more, err
}

func read(name, pick string, p Place) (out []Raw, more bool, err error) {
	ch, _ := syscall.UTF16PtrFromString(name)
	q, _ := syscall.UTF16PtrFromString("*[System[" + pick + " and " + p.after() + "]]")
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
				raw = withName(raw, nameOf)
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

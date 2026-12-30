package win

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

type Health struct {
	CPU    int    `json:"cpu"`  // percent
	Mem    int    `json:"mem"`  // percent
	Disk   int    `json:"disk"` // percent of the main disk
	Uptime int64  `json:"uptime"`
	OS     string `json:"os,omitempty"`
}

const ntVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// edition is what Windows calls itself, with the version people know: "Windows 11 Pro 25H2".
func edition() string {
	name, _ := regText(hklm, ntVersion, "ProductName")
	if name == "" {
		return "Windows"
	}
	build, _ := regText(hklm, ntVersion, "CurrentBuildNumber")
	if n, _ := strconv.Atoi(build); n >= 22000 { // Windows 11 still says 10 there
		name = strings.Replace(name, "Windows 10", "Windows 11", 1)
	}
	v, _ := regText(hklm, ntVersion, "DisplayVersion")
	return strings.TrimSpace(name + " " + v)
}

var idleWas, allWas uint64

// Look says how busy the PC is, since the last time it was asked.
func Look() *Health {
	h := &Health{OS: edition()}
	var idle, kernel, usr syscall.Filetime
	if ok, _, _ := sysTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&usr))); ok != 0 {
		v := func(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
		i, a := v(idle), v(kernel)+v(usr) // kernel time includes idle time
		if a > allWas {
			h.CPU = int(100 - (i-idleWas)*100/(a-allWas))
		}
		idleWas, allWas = i, a
	}
	var m struct {
		Length, Load uint32
		Rest         [7]uint64
	}
	m.Length = uint32(unsafe.Sizeof(m))
	if ok, _, _ := memStatus.Call(uintptr(unsafe.Pointer(&m))); ok != 0 {
		h.Mem = int(m.Load)
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	var free, total uint64
	d, _ := syscall.UTF16PtrFromString(drive + `\`)
	if ok, _, _ := diskFree.Call(uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)), 0); ok != 0 && total > 0 {
		h.Disk = int((total - free) * 100 / total)
	}
	ms, _, _ := uptimeMs.Call()
	h.Uptime = int64(ms / 1000)
	return h
}

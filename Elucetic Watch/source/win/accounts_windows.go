package win

// The rules for passwords and the state of the built-in accounts, through netapi32.dll.

import (
	"strconv"
	"syscall"
	"unsafe"
)

var (
	netapi    = syscall.NewLazyDLL("netapi32.dll")
	netModals = netapi.NewProc("NetUserModalsGet")
	netEnum   = netapi.NewProc("NetUserEnum")
	netFree   = netapi.NewProc("NetApiBufferFree")
)

func accounts(v map[string]string) {
	var p unsafe.Pointer
	if r, _, _ := netModals.Call(0, 0, uintptr(unsafe.Pointer(&p))); r == 0 && p != nil {
		v["pw-length"] = strconv.Itoa(int(*(*uint32)(p)))
		_, _, _ = netFree.Call(uintptr(p))
	}
	p = nil
	if r, _, _ := netModals.Call(0, 3, uintptr(unsafe.Pointer(&p))); r == 0 && p != nil {
		v["pw-lockout"] = strconv.Itoa(int((*[3]uint32)(p)[2]))
		_, _, _ = netFree.Call(uintptr(p))
	}
	type user struct { // USER_INFO_20
		name, full, comment uintptr
		flags, id           uint32
	}
	var read, total, more uint32
	p = nil
	r, _, _ := netEnum.Call(0, 20, 2, uintptr(unsafe.Pointer(&p)), 1<<20, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&more)))
	if r != 0 || p == nil {
		return
	}
	defer netFree.Call(uintptr(p))
	v["user-no-password"] = "no"
	for _, u := range unsafe.Slice((*user)(p), read) {
		on := u.flags&2 == 0
		switch u.id {
		case 500:
			v["user-admin"] = yesNo(on)
		case 501:
			v["user-guest"] = yesNo(on)
		default:
			if on && u.flags&0x20 != 0 { // it may have an empty password
				v["user-no-password"] = "yes"
			}
		}
	}
}

func yesNo(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

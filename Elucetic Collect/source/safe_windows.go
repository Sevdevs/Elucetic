//go:build windows

package main

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

// This program runs with an administrator's rights, now and then on a computer that can't be
// trusted. Windows looks for its libraries in the program's own folder first, and for other
// programs in a list of folders. Somebody could put something of theirs there. So: libraries
// only from Windows' own folder, and Windows' own programs only by their whole path.
func init() {
	const system32 = 0x800
	if p := syscall.NewLazyDLL("kernel32.dll").NewProc("SetDefaultDllDirectories"); p.Find() == nil { // since Windows 8
		_, _, _ = p.Call(system32)
	}
}

func windowsFolder(proc string) string {
	b := make([]uint16, 300)
	n, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc(proc).Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if n == 0 || int(n) >= len(b) {
		return ""
	}
	return syscall.UTF16ToString(b[:n])
}

func systemTool(name string) string {
	if name == "powershell.exe" {
		name = `WindowsPowerShell\v1.0\powershell.exe`
	}
	return filepath.Join(windowsFolder("GetSystemDirectoryW"), name)
}

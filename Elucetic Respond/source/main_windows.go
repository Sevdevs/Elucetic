//go:build windows

package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

func main() {
	// -background: started by Elucetic.exe, with no window and no browser tab;
	// Elucetic Home opens it. Stopped by Elucetic.exe.
	background := flag.Bool("background", false, "run without opening the browser (started by Elucetic.exe)")
	flag.Parse()
	k32 := syscall.NewLazyDLL("kernel32.dll")
	if t, err := syscall.UTF16PtrFromString("Elucetic Respond"); err == nil {
		k32.NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(t)))
	}
	exe, _ := os.Executable()
	dir := filepath.Join(filepath.Dir(exe), "respond-data")
	err := serve(dir, func(url string) {
		fmt.Printf("\n  ELUCETIC RESPOND  ·  version %s\n\n  Open %s in your browser (it opens by itself).\n  Incidents are kept in %s\n\n  Close this window to stop it.\n", version, url, dir)
		if !*background {
			_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		}
	})
	fmt.Println("  ×", err)
	if !*background {
		fmt.Scanln()
	}
	os.Exit(1)
}

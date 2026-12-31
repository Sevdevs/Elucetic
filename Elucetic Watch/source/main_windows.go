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
	names := flag.Bool("names", false, "tell the names this PC looks up (started by Watch itself)")
	flag.Parse()
	if *names {
		tellNames()
		return
	}
	if t, err := syscall.UTF16PtrFromString("Elucetic Watch"); err == nil {
		syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(t)))
	}
	exe, _ := os.Executable()
	dir := filepath.Join(filepath.Dir(exe), "watch-data")
	err := serve(dir, 0, 0, func(url string) {
		fmt.Printf("\n  ELUCETIC WATCH  ·  version %s\n\n  Open %s in your browser (it opens by itself).\n  Logs are kept in %s\n\n  Close this window to stop watching.\n", version, url, dir)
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

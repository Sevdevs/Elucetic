package guard

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const ruleName = "Elucetic block"

func netsh(args ...string) error {
	b := make([]uint16, 300)
	n, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if n == 0 || int(n) >= len(b) {
		return fmt.Errorf("Windows didn't say where it is")
	}
	c := exec.Command(filepath.Join(syscall.UTF16ToString(b[:n]), "netsh.exe"), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh: %v %.300s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Put makes one rule in Windows Firewall for up to 200 addresses. Blocking goes before allowing there.
func Put(l []Entry, _ time.Time) error {
	_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+ruleName) // it may not be there
	for i := 0; i < len(l); i += 200 {
		var a []string
		for _, e := range l[i:min(len(l), i+200)] {
			a = append(a, e.IP)
		}
		if err := netsh("advfirewall", "firewall", "add", "rule", "name="+ruleName, "dir=in", "action=block", "profile=any", "remoteip="+strings.Join(a, ","), "description=Addresses that Elucetic blocks for a while. It takes them away by itself."); err != nil {
			return err
		}
	}
	return nil
}

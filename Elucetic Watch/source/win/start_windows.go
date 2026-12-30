package win

// What starts by itself on this PC and the few files that decide something for all of
// it. Read again every minute: Windows only tells who changed them when auditing is on.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"elucetic-watch/files"
)

const maxValue = 2000

// Starts gives every name with what it says. unread tells about a name whether it could
// not be read this time.
func Starts() (now map[string]string, unread func(string) bool) {
	now = map[string]string{}
	var blind []string
	hide := func(p string) { blind = append(blind, strings.ToLower(p)) }
	type root struct {
		h    syscall.Handle
		name string
	}
	pc, me := root{hklm, `HKLM\`}, root{hkcu, `HKCU\`}
	put := func(r root, path, name string) {
		v, ok := regText(r.h, path, name)
		if !ok {
			hide(r.name + path + `\` + name)
		} else if v != "" {
			if len(v) > maxValue {
				v = v[:maxValue]
			}
			now[r.name+path+`\`+name] = strings.ToValidUTF8(v, "")
		}
	}
	all := func(r root, path string) {
		names, ok := regNames(r.h, path)
		if !ok {
			hide(r.name + path)
			return
		}
		for _, n := range names {
			put(r, path, n)
		}
	}
	const cv, nt = `SOFTWARE\Microsoft\Windows\CurrentVersion\`, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\`
	for _, r := range []root{pc, me} {
		all(r, cv+"Run")
		all(r, cv+"RunOnce")
		all(r, cv+`Policies\Explorer\Run`)
		put(r, nt+"Winlogon", "Shell")
		put(r, `SOFTWARE\Microsoft\Command Processor`, "AutoRun")
	}
	all(pc, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`)
	all(pc, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`)
	put(me, "Environment", "UserInitMprLogonScript")
	put(pc, nt+"Winlogon", "Userinit")
	for _, w := range []string{"", `WOW6432Node\`} {
		put(pc, `SOFTWARE\`+w+`Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs")
		put(pc, `SOFTWARE\`+w+`Microsoft\Windows NT\CurrentVersion\Windows`, "LoadAppInit_DLLs")
	}
	const ctl = `SYSTEM\CurrentControlSet\Control\`
	put(pc, ctl+"Session Manager", "BootExecute")
	for _, n := range []string{"Authentication Packages", "Security Packages", "Notification Packages"} {
		put(pc, ctl+"Lsa", n)
	}
	for _, m := range regKeys(hklm, ctl+`Print\Monitors`) {
		put(pc, ctl+`Print\Monitors\`+m, "Driver")
	}
	const ifeo = nt + "Image File Execution Options" // "start this instead of that program"
	for _, p := range regKeys(hklm, ifeo) {
		put(pc, ifeo+`\`+p, "Debugger")
	}
	for _, p := range regKeys(hklm, nt+"SilentProcessExit") {
		put(pc, nt+`SilentProcessExit\`+p, "MonitorProcess")
	}

	win := os.Getenv("SystemRoot")
	sys := filepath.Join(win, "System32")
	hash := func(p string) string {
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				hide(p)
			}
			return ""
		}
		b, err := os.ReadFile(p)
		if err != nil {
			hide(p)
			return ""
		}
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:16])
	}
	home, _ := os.UserHomeDir()
	const startup = `Microsoft\Windows\Start Menu\Programs\Startup\*`
	for _, g := range []string{
		filepath.Join(sys, `drivers\etc\hosts`), filepath.Join(sys, `GroupPolicy\*\Scripts\*.ini`),
		filepath.Join(sys, `WindowsPowerShell\v1.0\*rofile.ps1`),
		filepath.Join(os.Getenv("ProgramFiles"), `PowerShell\7\*rofile.ps1`),
		filepath.Join(home, `Documents\WindowsPowerShell\*rofile.ps1`), filepath.Join(home, `Documents\PowerShell\*rofile.ps1`),
		filepath.Join(os.Getenv("ProgramData"), startup), filepath.Join(os.Getenv("APPDATA"), startup),
	} {
		ps, _ := filepath.Glob(g)
		for _, p := range ps {
			if strings.EqualFold(filepath.Base(p), "desktop.ini") {
				continue
			}
			if h := hash(p); h != "" {
				now[p] = h
			}
		}
	}
	// The programs of the sign-in screen: updates change them, a copy of cmd.exe is a back door.
	shells := map[string]bool{}
	for _, p := range []string{`cmd.exe`, `WindowsPowerShell\v1.0\powershell.exe`} {
		if h := hash(filepath.Join(sys, p)); h != "" {
			shells[h] = true
		}
	}
	for _, p := range []string{"sethc.exe", "utilman.exe", "osk.exe", "Magnify.exe", "Narrator.exe", "DisplaySwitch.exe", "AtBroker.exe"} {
		p = filepath.Join(sys, p)
		if h := hash(p); shells[h] {
			now[p] = same
		} else if h != "" {
			now[p] = "itself"
		}
	}
	return now, func(p string) bool {
		p = strings.ToLower(p)
		for _, b := range blind {
			if p == b || strings.HasPrefix(p, b+`\`) {
				return true
			}
		}
		return false
	}
}

// StartNews compares with the last look. The first look is the starting point.
func StartNews(old map[string]string) (now map[string]string, out []Said) {
	now, unread := Starts()
	if old != nil {
		out = Say(files.Diff(old, now, unread))
		for p, v := range old { // what can't be read now is still there
			if _, ok := now[p]; !ok && unread(p) {
				now[p] = v
			}
		}
	}
	return
}

func multi(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	var out []string
	for len(u) > 0 {
		s := syscall.UTF16ToString(u)
		if s == "" {
			break
		}
		out = append(out, s)
		n := len(syscall.StringToUTF16(s))
		u = u[min(n, len(u)):]
	}
	return strings.Join(out, ", ")
}

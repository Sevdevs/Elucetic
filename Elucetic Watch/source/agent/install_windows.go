package main

// Installing and removing the agent. It runs as a service under an account of its
// own that Windows makes for it (NT SERVICE\EluceticAgent). That account may read
// the event logs and write in the agent's own data folder; it is no administrator,
// and all special rights are taken from it.

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"elucetic-watch/files"
	"elucetic-watch/guard"
	"elucetic-watch/win"
)

const (
	title     = "Elucetic Agent"
	removeKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\EluceticAgent`
)

var (
	scManager   = advapi.NewProc("OpenSCManagerW")
	scOpen      = advapi.NewProc("OpenServiceW")
	scCreate    = advapi.NewProc("CreateServiceW")
	scChange    = advapi.NewProc("ChangeServiceConfigW")
	scStart     = advapi.NewProc("StartServiceW")
	scControl   = advapi.NewProc("ControlService")
	scQuery     = advapi.NewProc("QueryServiceStatus")
	scDelete    = advapi.NewProc("DeleteService")
	scClose     = advapi.NewProc("CloseServiceHandle")
	netapi      = syscall.NewLazyDLL("netapi32.dll")
	groupAdd    = netapi.NewProc("NetLocalGroupAddMembers")
	groupRemove = netapi.NewProc("NetLocalGroupDelMembers")
	shell       = syscall.NewLazyDLL("shell32.dll")
	isAdmin     = shell.NewProc("IsUserAnAdmin")
	execute     = shell.NewProc("ShellExecuteW")
	sysDir      = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	message     = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
)

const (
	noSuchService = syscall.Errno(1060)
	alreadyRuns   = syscall.Errno(1056)
	notRunning    = syscall.Errno(1062)
	allRights     = 0xF01FF
)

// home is the agent's folder. The place comes from Windows itself, not from a variable that anyone can set.
func home() string {
	p := win.Text(`SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramFilesDir")
	if p == "" {
		p = `C:\Program Files`
	}
	return filepath.Join(p, title)
}

func own(cmd string, args []string) bool {
	var err error
	switch cmd {
	case "install":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		server := fs.String("server", "", "Watch's address, host:port")
		pin := fs.String("pin", "", "Watch's key (SHA-256, base64)")
		code := fs.String("code", "", "the one-time code")
		rec := fs.Bool("record", false, "have Windows record which programs start, what PowerShell runs and new scheduled tasks")
		_ = fs.Parse(args)
		if err = install(*server, *pin, *code); err == nil && *rec {
			if e := record(true); e != nil {
				fmt.Println("Elucetic: note: Windows doesn't record which programs start:", e)
			} else {
				fmt.Println("Elucetic: Windows records which programs start from now on. Undo it with record-off.")
			}
		}
	case "apply-update":
		if ok, e := asUpdate(); ok {
			err = e
		} else {
			err = applyUpdate()
		}
	case "updates-on", "updates-off":
		if !admin() {
			err = errors.New("this needs an administrator")
		} else if cmd == "updates-on" {
			err = updatesOn(filepath.Join(home(), "elucetic-agent.exe"))
		} else if err = deleteService(updateService); errors.Is(err, noSuchService) {
			err = nil
		}
		if err == nil {
			fmt.Println(map[bool]string{true: "Elucetic: this agent can be updated from Watch.", false: "Elucetic: this agent can't be updated from Watch any more."}[cmd == "updates-on"])
		}
	case "record-on", "record-off":
		if !admin() {
			err = errors.New("this needs an administrator")
		} else if err = record(cmd == "record-on"); err == nil {
			fmt.Println(map[bool]string{true: "Elucetic: Windows records which programs start, what PowerShell runs and new scheduled tasks from now on.", false: "Elucetic: Windows records what it did before."}[cmd == "record-on"])
		}
	case "uninstall":
		err = uninstall(len(args) > 0 && args[0] == "-window")
	case "run":
		if len(args) > 0 { // by hand, with -config
			return false
		}
		ok, e := asService(defaultConfig())
		if !ok {
			fmt.Fprintln(os.Stderr, "Windows starts this by itself, as the service "+title+".")
			os.Exit(2)
		}
		err = e
	default:
		return false
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Elucetic:", err)
		os.Exit(1)
	}
	return true
}

func admin() bool { r, _, _ := isAdmin.Call(); return r != 0 }

var texts []*uint16 // what Windows is still reading must not be cleaned up

func w16(s string) uintptr {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("")
	}
	texts = append(texts, p)
	return uintptr(unsafe.Pointer(p))
}

// tool runs one of Windows' own programs, from Windows' own folder.
func tool(name string, args ...string) error {
	b := make([]uint16, 300)
	n, _, _ := sysDir.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if n == 0 || int(n) >= len(b) {
		return errors.New("Windows didn't say where it is")
	}
	c := exec.Command(filepath.Join(syscall.UTF16ToString(b[:n]), name), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// serviceSID is the account's number. Windows makes it from the service's name.
func serviceSID(name string) string {
	var b []byte
	for _, c := range utf16.Encode([]rune(strings.ToUpper(name))) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	h := sha1.Sum(b)
	s := "S-1-5-80"
	for i := 0; i < 20; i += 4 {
		s += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(h[i:]))
	}
	return s
}

// logReader puts the account in the group Event Log Readers, or takes it out.
func logReader(in bool) error {
	readers, err := syscall.StringToSid("S-1-5-32-573")
	if err != nil {
		return err
	}
	group, _, _, err := readers.LookupAccount("") // it has another name in every language
	if err != nil {
		return err
	}
	me, err := syscall.StringToSid(serviceSID(serviceName))
	if err != nil {
		return err
	}
	call := groupRemove
	if in {
		call = groupAdd
	}
	r, _, _ := call.Call(0, w16(group), 0, uintptr(unsafe.Pointer(&me)), 1)
	runtime.KeepAlive(me)
	if r != 0 && !(in && r == 1378) && !(!in && r == 1377) { // it is already so
		return syscall.Errno(r)
	}
	return nil
}

func withService(rights uintptr, fn func(h uintptr) error) error {
	return withServiceNamed(serviceName, rights, fn)
}

func withServiceNamed(name string, rights uintptr, fn func(h uintptr) error) error {
	m, _, err := scManager.Call(0, 0, 1) // to connect
	if m == 0 {
		return err
	}
	defer scClose.Call(m)
	h, _, err := scOpen.Call(m, w16(name), rights)
	if h == 0 {
		return err
	}
	defer scClose.Call(h)
	return fn(h)
}

func stateOf(h uintptr) uint32 {
	var st status
	if r, _, _ := scQuery.Call(h, uintptr(unsafe.Pointer(&st))); r == 0 {
		return 0
	}
	return st.State
}

func stopService() error {
	return withService(allRights, func(h uintptr) error {
		var st status
		if r, _, err := scControl.Call(h, 1, uintptr(unsafe.Pointer(&st))); r == 0 && !errors.Is(err, notRunning) {
			return err
		}
		for range 100 {
			if stateOf(h) == svcStopped {
				return nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.New("the agent that is there doesn't stop")
	})
}

func startService() error {
	return withService(allRights, func(h uintptr) error {
		if r, _, err := scStart.Call(h, 0, 0); r == 0 && !errors.Is(err, alreadyRuns) {
			return err
		}
		for range 100 {
			if stateOf(h) == svcRunning {
				return nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.New("Windows didn't get the service going")
	})
}

// makeService creates the service, or puts an existing one right.
func makeService(exe string) error {
	return createService(serviceName, title, `"`+exe+`" run`, 2, `NT SERVICE\`+serviceName)
}

// createService: start is 2 for with Windows, 3 for when asked. Without a user it runs as Windows itself.
func createService(name, shown, path string, start uintptr, user string) error {
	const normalErrors, ownProcess = 1, 0x10
	// The account has no password: that must be nothing (0). An empty text is a wrong password to Windows (error 1057).
	who := w16("LocalSystem")
	if user != "" {
		who = w16(user)
	}
	err := withServiceNamed(name, allRights, func(h uintptr) error {
		if r, _, err := scChange.Call(h, ownProcess, start, normalErrors, w16(path), 0, 0, 0, who, 0, w16(shown)); r == 0 {
			return err
		}
		return nil
	})
	if !errors.Is(err, noSuchService) {
		return err
	}
	m, _, err := scManager.Call(0, 0, 1|2) // to connect and create
	if m == 0 {
		return err
	}
	defer scClose.Call(m)
	h, _, err := scCreate.Call(m, w16(name), w16(shown), allRights, ownProcess, start, normalErrors, w16(path), 0, 0, 0, who, 0)
	if h == 0 {
		return err
	}
	_, _, _ = scClose.Call(h)
	return nil
}

func deleteService(name string) error {
	return withServiceNamed(name, allRights, func(h uintptr) error {
		if r, _, err := scDelete.Call(h); r == 0 {
			return err
		}
		return nil
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func install(server, pin, code string) (err error) {
	if !admin() {
		return errors.New("this needs an administrator: right-click Start, choose Terminal (Admin), and paste the command there")
	}
	if server == "" || pin == "" || code == "" {
		return errors.New("copy the whole command from Watch: a part is missing")
	}
	dir := home()
	exe, data := filepath.Join(dir, "elucetic-agent.exe"), filepath.Join(dir, "data")
	config, state := filepath.Join(data, "agent.json"), filepath.Join(data, "state.json")
	err = stopService()
	was := !errors.Is(err, noSuchService)
	if was && err != nil {
		return err
	}
	defer func() {
		switch {
		case err == nil:
		case was:
			_ = startService() // the one that was there goes on as before
		default:
			_ = logReader(false)
			_ = deleteService(serviceName)
			_ = deleteService(updateService)
			_ = os.RemoveAll(data)
			_ = tool("reg.exe", "delete", removeKey, "/f")
			sweep(dir)
		}
	}()
	if err := os.MkdirAll(data, 0o700); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(self, exe) {
		if _, e := os.Stat(filepath.Join(dir, "guard.json")); e == nil { // the guard is this same program
			guardPause(true)
			defer guardPause(false)
		}
		if err := copyFile(self, exe); err != nil {
			return err
		}
	}
	if err := makeService(exe); err != nil {
		return fmt.Errorf("Windows didn't accept the service: %w", err)
	}
	// Only Windows, administrators and the agent itself may see its key.
	if err := tool("icacls.exe", data, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*"+serviceSID(serviceName)+":(OI)(CI)M"); err != nil {
		return err
	}
	fmt.Println("Elucetic: connecting to Watch...")
	if err := enrol(config, server, pin, code); err != nil {
		return fmt.Errorf("Watch at %s: %w", server, err)
	}
	_ = os.Remove(state) // for Watch this is a new device: it gets the last day again
	noSecurity := logReader(true)
	for _, c := range [][]string{
		{"description", serviceName, "Reads this PC's logs and settings and sends them, encrypted, to Elucetic Watch. It can't change anything."},
		{"failure", serviceName, "reset=", "86400", "actions=", "restart/10000/restart/60000/restart/300000"},
		{"failureflag", serviceName, "1"},
		{"config", serviceName, "start=", "delayed-auto"},
		{"sidtype", serviceName, "unrestricted"},
		{"privs", serviceName, "SeChangeNotifyPrivilege"}, // and no other special right
	} {
		if e := tool("sc.exe", c...); e != nil {
			fmt.Println("Elucetic: note:", e)
		}
	}
	for _, v := range [][]string{{"DisplayName", "REG_SZ", title}, {"Publisher", "REG_SZ", "Elucetic"}, {"DisplayVersion", "REG_SZ", version}, {"DisplayIcon", "REG_SZ", exe},
		{"UninstallString", "REG_SZ", `"` + exe + `" uninstall`}, {"InstallLocation", "REG_SZ", dir}, {"NoModify", "REG_DWORD", "1"}, {"NoRepair", "REG_DWORD", "1"}} {
		if e := tool("reg.exe", "add", removeKey, "/v", v[0], "/t", v[1], "/d", v[2], "/f"); e != nil {
			fmt.Println("Elucetic: note:", e)
			break
		}
	}
	_ = os.Remove(filepath.Join(dir, "update.json"))
	if e := updatesOn(exe); e != nil {
		fmt.Println("Elucetic: note: this agent can't be updated from Watch:", e)
	}
	if err := startService(); err != nil {
		return fmt.Errorf("the service didn't start (if your company manages this PC, its rules may forbid NT SERVICE accounts to log on as a service): %w", err)
	}
	for range 120 { // the agent writes this file after Watch has taken its first report
		if _, e := os.Stat(state); e == nil {
			if noSecurity != nil {
				fmt.Println("Elucetic: it can't read the Security log yet, so it won't see sign-ins:", noSecurity)
			}
			fmt.Println("Elucetic: done. This PC now shows in Watch. Remove the agent under Settings, Apps when you don't need it any more.")
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Println("Elucetic: installed, but Watch hasn't heard from it yet. What went wrong is in " + filepath.Join(data, "agent.log"))
	return nil
}

func uninstall(window bool) error {
	if !admin() { // from Settings, Apps: Windows asks for permission
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if r, _, _ := execute.Call(0, w16("runas"), w16(self), w16("uninstall -window"), 0, 0); r <= 32 {
			return errors.New("this needs an administrator")
		}
		return nil
	}
	if err := stopService(); err != nil && !errors.Is(err, noSuchService) {
		return err
	}
	_ = logReader(false)
	_ = deleteService(updateService)
	if err := deleteService(serviceName); err != nil && !errors.Is(err, noSuchService) {
		return err
	}
	dir := home()
	if _, err := os.Stat(filepath.Join(dir, "guard.json")); err == nil {
		guardRemove()
		_ = guard.Put(nil, time.Now())
		for _, f := range []string{"guard.json", "state.json", "state.tmp", "last.json"} {
			_ = os.Remove(filepath.Join(dir, f))
		}
	}
	_ = who(false, false, nil) // Windows records what it did before the agent came
	if win.Text(files.RecordKey, "SecurityLog") != "" {
		_ = record(false)
	}
	if err := os.RemoveAll(filepath.Join(dir, "data")); err != nil {
		return err
	}
	_ = tool("reg.exe", "delete", removeKey, "/f")
	sweep(dir)
	text := "The Elucetic agent was removed. Remove the device in Watch too."
	fmt.Println(text)
	if window {
		_, _, _ = message.Call(0, w16(text), w16(title), 0x40)
	}
	return nil
}

// sweep removes the program and its folder. A program can't delete itself while it
// runs, so Windows does it three seconds later.
func sweep(dir string) {
	b := make([]uint16, 300)
	n, _, _ := sysDir.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if n == 0 || int(n) >= len(b) {
		return
	}
	sys := syscall.UTF16ToString(b[:n])
	c := exec.Command(filepath.Join(sys, "cmd.exe"))
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000,
		CmdLine: fmt.Sprintf(`cmd.exe /d /c ""%s\ping.exe" -n 4 127.0.0.1 >nul & del /q "%s" "%s" "%s" "%s" & rmdir "%s""`, sys, filepath.Join(dir, "elucetic-agent.exe"), filepath.Join(dir, "elucetic-agent.exe.old"), filepath.Join(dir, "update.json"), filepath.Join(dir, "setup.exe"), dir)}
	c.Dir = sys
	_ = c.Start()
}

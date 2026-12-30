package win

// This PC's settings, open ports and software: from the registry and from
// iphlpapi.dll, without starting any program and without administrator rights.
// What Windows keeps for administrators stays unknown and is shown that way.

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi     = syscall.NewLazyDLL("advapi32.dll")
	regEnumVal = advapi.NewProc("RegEnumValueW")
	tcpTable   = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
)

const (
	hklm    = syscall.Handle(syscall.HKEY_LOCAL_MACHINE)
	hkcu    = syscall.Handle(syscall.HKEY_CURRENT_USER)
	regRead = syscall.KEY_READ | 0x0100 // the 64-bit registry
)

type Software struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Maker   string `json:"maker,omitempty"`
}

type Port struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
	Prog string `json:"prog,omitempty"`
}

type Facts struct {
	OS       string            `json:"os"`
	Software []Software        `json:"software"`
	Ports    []Port            `json:"ports"`
	Values   map[string]string `json:"values"`
}

func regOpen(root syscall.Handle, path string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var k syscall.Handle
	return k, syscall.RegOpenKeyEx(root, p, 0, regRead, &k)
}

// regText reads a text or a number. ok is false when Windows would not say; a
// value that isn't there is "" and ok.
func regText(root syscall.Handle, path, name string) (string, bool) {
	k, err := regOpen(root, path)
	if err != nil {
		return "", errors.Is(err, syscall.ERROR_FILE_NOT_FOUND)
	}
	defer syscall.RegCloseKey(k)
	return regValue(k, name)
}

func regValue(k syscall.Handle, name string) (string, bool) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var kind, size uint32
	if err := syscall.RegQueryValueEx(k, n, nil, &kind, nil, &size); err != nil {
		return "", errors.Is(err, syscall.ERROR_FILE_NOT_FOUND)
	}
	if size == 0 {
		return "", true
	}
	if size > 64<<10 {
		return "", false
	}
	b := make([]byte, size+4)
	if err := syscall.RegQueryValueEx(k, n, nil, &kind, &b[0], &size); err != nil {
		return "", false
	}
	switch kind {
	case syscall.REG_DWORD:
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b)), 10), true
	case syscall.REG_QWORD:
		if size < 8 {
			return "", false
		}
		return strconv.FormatUint(binary.LittleEndian.Uint64(b), 10), true
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		u := make([]uint16, size/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		return syscall.UTF16ToString(u), true
	case syscall.REG_MULTI_SZ:
		return multi(b[:size]), true
	}
	return "", false
}

func regKeys(root syscall.Handle, path string) (out []string) {
	k, err := regOpen(root, path)
	if err != nil {
		return nil
	}
	defer syscall.RegCloseKey(k)
	for i := uint32(0); i < 20000; i++ {
		var b [256]uint16
		n := uint32(len(b))
		if syscall.RegEnumKeyEx(k, i, &b[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		out = append(out, syscall.UTF16ToString(b[:n]))
	}
	return
}

// regNames lists the names of a key's values.
func regNames(root syscall.Handle, path string) ([]string, bool) {
	k, err := regOpen(root, path)
	if err != nil {
		return nil, errors.Is(err, syscall.ERROR_FILE_NOT_FOUND)
	}
	defer syscall.RegCloseKey(k)
	var out []string
	for i := 0; i < 5000; i++ {
		b := make([]uint16, 16384)
		n := uint32(len(b))
		r, _, _ := regEnumVal.Call(uintptr(k), uintptr(i), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0, 0, 0)
		if r != 0 {
			return out, syscall.Errno(r) == errNoMore
		}
		out = append(out, syscall.UTF16ToString(b[:n]))
	}
	return out, true
}

var reDrive = regexp.MustCompile(`^[A-Za-z]:\\?\*?$`)

// ReadFacts looks at the settings, ports and software of this PC.
func ReadFacts() Facts {
	f := Facts{OS: "windows", Values: map[string]string{}}
	put := func(as string, path, name string) {
		if v, ok := regText(hklm, path, name); ok {
			f.Values[as] = v
		}
	}
	const (
		sys  = `SYSTEM\CurrentControlSet\`
		pol  = `SOFTWARE\Policies\Microsoft\`
		fire = sys + `Services\SharedAccess\Parameters\FirewallPolicy\`
		cur  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	)
	for _, p := range []string{"Public", "Standard", "Domain"} {
		put("fw:"+p, fire+p+"Profile", "EnableFirewall")
		put("fw-policy:"+p, pol+`WindowsFirewall\`+p+"Profile", "EnableFirewall")
	}
	put("uac", cur, "EnableLUA")
	put("uac-ask", cur, "ConsentPromptBehaviorAdmin")
	put("defender-off", pol+`Windows Defender`, "DisableAntiSpyware")
	put("defender-realtime-off", `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring")
	if n, ok := regNames(hklm, `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`); ok {
		f.Values["defender-skips-drive"] = "no"
		for _, p := range n {
			if reDrive.MatchString(p) {
				f.Values["defender-skips-drive"] = "yes"
			}
		}
	}
	if v, ok := regText(hklm, sys+`Control\Terminal Server`, "fDenyTSConnections"); ok {
		f.Values["rdp"] = map[bool]string{true: "on", false: "off"}[v == "0"]
	}
	put("rdp-nla", sys+`Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication")
	put("smb1", sys+`Services\LanmanServer\Parameters`, "SMB1")
	put("smb-guest", sys+`Services\LanmanWorkstation\Parameters`, "AllowInsecureGuestAuth")
	put("autologon", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "AutoAdminLogon")
	put("wdigest", sys+`Control\SecurityProviders\WDigest`, "UseLogonCredential")
	put("lsa", sys+`Control\Lsa`, "RunAsPPL")
	if b := Text(ntVersion, "CurrentBuildNumber"); b != "" {
		if u := Text(ntVersion, "UBR"); u != "" {
			f.Values["build"], f.Values["edition"] = "10.0."+b+"."+u, edition()
		}
	}
	put("secureboot", sys+`Control\SecureBoot\State`, "UEFISecureBootEnabled")
	put("updates-off", pol+`Windows\WindowsUpdate\AU`, "NoAutoUpdate")
	if v, ok := regText(hklm, `SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, "PauseUpdatesExpiryTime"); ok {
		t, err := time.Parse(time.RFC3339, v)
		f.Values["updates-paused"] = map[bool]string{true: "yes", false: "no"}[err == nil && t.After(time.Now())]
	}
	put("llmnr", pol+`Windows NT\DNSClient`, "EnableMulticast")
	put("ps-log", pol+`Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging")

	for as, at := range Settings {
		put(as, at[0], at[1])
	}
	accounts(f.Values)

	const un = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	seen := map[Software]bool{}
	for _, at := range []struct {
		root syscall.Handle
		path string
	}{{hklm, un}, {hklm, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`}, {hkcu, un}} {
		for _, id := range regKeys(at.root, at.path) {
			k, err := regOpen(at.root, at.path+`\`+id)
			if err != nil {
				continue
			}
			get := func(n string) string { v, _ := regValue(k, n); return v }
			s := Software{Name: get("DisplayName"), Version: get("DisplayVersion"), Maker: get("Publisher")}
			part := get("SystemComponent") == "1" || get("ParentKeyName") != "" // pieces and patches of other programs
			syscall.RegCloseKey(k)
			if s.Name != "" && !part && !seen[s] {
				seen[s] = true
				f.Software = append(f.Software, s)
			}
		}
	}
	f.Ports = listening()
	return f
}

// listening asks Windows which TCP ports are open, and by which program.
func listening() (out []Port) {
	names := running()
	for _, fam := range []struct{ af, row, addr, port, pid, size int }{{2, 24, 4, 8, 20, 4}, {23, 56, 0, 20, 52, 16}} {
		size := uint32(64 << 10)
		var b []byte
		for try := 0; ; try++ {
			b = make([]byte, size)
			r, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(fam.af), 3, 0) // 3: listeners, with their process
			if r == 0 {
				break
			}
			if syscall.Errno(r) != errSmallBuffer || try == 5 {
				b = nil
				break
			}
			size += 4096 // it may grow in between
		}
		if len(b) < 4 {
			continue
		}
		n := int(binary.LittleEndian.Uint32(b))
		for i := 0; i < n && 4+(i+1)*fam.row <= len(b); i++ {
			r := b[4+i*fam.row:]
			a, ok := netip.AddrFromSlice(r[fam.addr : fam.addr+fam.size])
			if !ok {
				continue
			}
			pid := binary.LittleEndian.Uint32(r[fam.pid:])
			out = append(out, Port{Addr: a.String(), Port: int(binary.BigEndian.Uint16(r[fam.port:])), Prog: names[pid]})
		}
	}
	return
}

// running lists the programs by number. Windows tells this to everyone, also about
// its own protected parts, so nothing has to be opened.
func running() map[uint32]string {
	out := map[uint32]string{}
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(h)
	e := syscall.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		out[e.ProcessID] = syscall.UTF16ToString(e.ExeFile[:])
	}
	out[4] = "Windows"
	return out
}

// Text reads one text or number from the part of the registry that counts for the whole PC.
func Text(path, name string) string { v, _ := regText(hklm, path, name); return v }

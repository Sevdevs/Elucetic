//go:build linux

package main

// What this computer looks like from the inside: settings that matter for
// security, open ports and installed software. It is read, never changed, and
// Watch decides what it means. A setting that can't be read is left out.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Software struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Maker   string `json:"maker,omitempty"`
	Source  string `json:"source,omitempty"` // the package it was built from and its version, as the distribution says it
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

// root is where the file system starts; the tests use another one.
func readFacts(root string) *Facts {
	f := &Facts{OS: "linux", Values: map[string]string{}, Ports: listening(root), Software: software(root)}
	v := f.Values
	at := func(p string) string { return filepath.Join(root, p) }

	if _, err := os.Stat(at("/etc/ssh/sshd_config")); err == nil {
		v["ssh"] = "yes"
		set, all := sshd(root)
		for _, k := range []string{"permitrootlogin", "passwordauthentication", "permitemptypasswords", "x11forwarding", "maxauthtries", "ignorerhosts", "hostbasedauthentication", "permituserenvironment",
			"clientaliveinterval", "logingracetime", "protocol", "ciphers", "macs", "kexalgorithms", "loglevel", "usepam", "strictmodes"} {
			if x, ok := set[k]; ok || all {
				v["ssh:"+k] = x
			}
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		v["ssh"] = "no"
	}
	if b, err := os.ReadFile(at("/etc/passwd")); err == nil {
		v["uid0"], v["nopass"] = "", ""
		for _, l := range strings.Split(string(b), "\n") {
			p := strings.Split(l, ":")
			if len(p) < 7 {
				continue
			}
			if p[2] == "0" && p[0] != "root" {
				v["uid0"] = "yes"
			}
			if p[1] == "" {
				v["nopass"] = "yes"
			}
		}
	}
	for _, p := range []string{"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/crontab", "/etc/gshadow", "/etc/group", "/etc/ssh/sshd_config", "/etc/sudoers.d", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly", "/root", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"} {
		st, err := os.Stat(at(p))
		if err == nil {
			v["mode:"+p] = strconv.FormatUint(uint64(st.Mode().Perm()), 8)
		} else if errors.Is(err, fs.ErrNotExist) {
			v["mode:"+p] = ""
		}
	}
	for _, k := range []string{"kernel/randomize_va_space", "fs/protected_symlinks", "net/ipv4/conf/all/accept_redirects", "kernel/dmesg_restrict", "kernel/kptr_restrict", "kernel/yama/ptrace_scope",
		"kernel/unprivileged_bpf_disabled", "kernel/kexec_load_disabled", "kernel/perf_event_paranoid", "net/core/bpf_jit_harden", "fs/protected_hardlinks", "fs/protected_fifos", "fs/protected_regular", "fs/suid_dumpable",
		"net/ipv4/conf/all/send_redirects", "net/ipv4/conf/all/accept_source_route", "net/ipv4/conf/all/rp_filter", "net/ipv4/conf/all/log_martians", "net/ipv4/conf/all/secure_redirects",
		"net/ipv4/tcp_syncookies", "net/ipv4/icmp_echo_ignore_broadcasts", "net/ipv6/conf/all/accept_redirects", "net/ipv6/conf/all/accept_source_route"} {
		if b, err := os.ReadFile(at("/proc/sys/" + k)); err == nil {
			v["sysctl:"+k] = strings.TrimSpace(string(b))
		}
	}
	// A firewall: known to be on, known to be off, or left out when there is no telling.
	if b, err := os.ReadFile(at("/etc/ufw/ufw.conf")); err == nil {
		v["firewall"] = "off"
		if regexp.MustCompile(`(?mi)^\s*ENABLED\s*=\s*"?yes`).Match(b) {
			v["firewall"] = "on"
		}
	}
	if v["firewall"] != "on" && root == "/" && (active("firewalld") || active("nftables")) {
		v["firewall"] = "on"
	}
	if _, err := os.Stat(at("/etc/apt")); err == nil {
		v["updates"] = "off"
		files, _ := filepath.Glob(at("/etc/apt/apt.conf.d/*"))
		on := regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"([^"]*)"`)
		for _, p := range files { // read in order of name: the last one counts
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for _, m := range on.FindAllSubmatch(b, -1) {
				v["updates"] = map[bool]string{true: "off", false: "on"}[string(m[1]) == "0" || len(m[1]) == 0]
			}
		}
	} else if root == "/" && (active("dnf-automatic.timer") || active("dnf5-automatic.timer")) {
		v["updates"] = "on"
	}
	more(root, v)
	if b, err := os.ReadFile(at("/etc/os-release")); err == nil {
		for k, as := range map[string]string{"ID": "distro", "VERSION_ID": "release", "VERSION_CODENAME": "codename"} {
			if m := regexp.MustCompile(`(?m)^` + k + `="?([^"\n]+)`).FindSubmatch(b); m != nil {
				v[as] = strings.ToLower(string(m[1]))
			}
		}
	}
	v["restart"] = "no"
	if _, err := os.Stat(at("/run/reboot-required")); err == nil {
		v["restart"] = "yes"
	}
	return f
}

func active(unit string) bool {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil
}

// sshd reads the settings the way sshd does: the first value counts, files that
// are included count where they are named, and what follows Match is only for
// some users. all is false when a part could not be read, because an earlier
// value may be in there.
func sshd(root string) (set map[string]string, all bool) {
	set, all = map[string]string{}, true
	var read func(path string, depth int) bool
	read = func(path string, depth int) bool { // false: stop altogether
		b, err := os.ReadFile(path)
		if err != nil {
			all = false
			return false
		}
		s := bufio.NewScanner(bytes.NewReader(b))
		for s.Scan() {
			l := strings.TrimSpace(s.Text())
			if l == "" || l[0] == '#' {
				continue
			}
			i := strings.IndexAny(l, " \t=")
			if i < 0 {
				continue
			}
			k, val := strings.ToLower(l[:i]), strings.TrimSpace(strings.TrimLeft(l[i:], " \t="))
			switch k {
			case "match":
				return depth > 0 // in an included file, only until the end of that file
			case "include":
				if depth > 8 {
					all = false
					return false
				}
				for _, g := range strings.Fields(val) {
					g = strings.Trim(g, `"`)
					if !filepath.IsAbs(g) {
						g = "/etc/ssh/" + g
					}
					ps, _ := filepath.Glob(filepath.Join(root, g))
					for _, p := range ps {
						if !read(p, depth+1) {
							return false
						}
					}
				}
			default:
				if i := strings.Index(val, " #"); i >= 0 {
					val = val[:i]
				}
				if _, ok := set[k]; !ok {
					set[k] = strings.ToLower(strings.Trim(strings.TrimSpace(val), `"`))
				}
			}
		}
		if s.Err() != nil {
			all = false
			return false
		}
		return true
	}
	read(filepath.Join(root, "/etc/ssh/sshd_config"), 0)
	return
}

func listening(root string) (out []Port) {
	out = []Port{}
	for _, n := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(filepath.Join(root, "/proc/net", n))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(l)
			if len(f) < 4 || f[3] != "0A" { // 0A: listening
				continue
			}
			h, p, _ := strings.Cut(f[1], ":")
			port, err := strconv.ParseUint(p, 16, 16)
			a, ok := kernelAddr(h)
			if err == nil && ok {
				out = append(out, Port{Addr: a.String(), Port: int(port)})
			}
		}
	}
	return
}

// kernelAddr: the kernel writes each group of four bytes back to front.
func kernelAddr(h string) (netip.Addr, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b)%4 != 0 {
		return netip.Addr{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return netip.AddrFromSlice(b)
}

func software(root string) []Software {
	out := []Software{}
	if f, err := os.Open(filepath.Join(root, "/var/lib/dpkg/status")); err == nil {
		defer f.Close()
		s := bufio.NewScanner(f)
		s.Buffer(nil, 4<<20)
		var p Software
		in := false
		end := func() {
			if in && p.Name != "" {
				out = append(out, p)
			}
			p, in = Software{}, false
		}
		for s.Scan() {
			l := s.Text()
			if l == "" {
				end()
				continue
			}
			k, val, _ := strings.Cut(l, ": ")
			switch k {
			case "Package":
				p.Name = val
			case "Version":
				p.Version = val
			case "Maintainer":
				p.Maker, _, _ = strings.Cut(val, " <")
			case "Source": // openssl, or util-linux (2.39.3-9ubuntu6.7)
				p.Source = strings.NewReplacer("(", "", ")", "").Replace(val)
			case "Status":
				in = strings.HasSuffix(val, " installed")
			}
		}
		end()
		return out
	}
	if f, err := os.Open(filepath.Join(root, "/lib/apk/db/installed")); err == nil {
		defer f.Close()
		return append(out, apkList(f)...)
	}
	if root != "/" {
		return out
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	b, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SOURCERPM}\n`).Output()
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if s, ok := rpmLine(l); ok {
			out = append(out, s)
		}
	}
	return out
}

// rpmLine: name, epoch, version, maker and the package it was built from, such as openssl-3.2.2-6.el9.src.rpm.
func rpmLine(l string) (s Software, ok bool) {
	p := strings.Split(l, "\t")
	if len(p) != 5 || p[0] == "" || p[0] == "gpg-pubkey" {
		return
	}
	s = Software{Name: p[0], Version: p[2], Maker: strings.TrimPrefix(p[3], "(none)")}
	epoch := ""
	if p[1] != "0" && p[1] != "(none)" && p[1] != "" {
		epoch = p[1] + ":"
	}
	s.Version = epoch + s.Version
	from := strings.TrimSuffix(strings.TrimSuffix(p[4], ".src.rpm"), ".nosrc.rpm")
	if i := strings.LastIndexByte(from, '-'); i > 0 {
		if j := strings.LastIndexByte(from[:i], '-'); j > 0 {
			s.Source = from[:j] + " " + epoch + from[j+1:]
		}
	}
	return s, true
}

// apkList reads what Alpine has installed: P name, V version, o the package it was built from.
func apkList(r io.Reader) (out []Software) {
	var p Software
	s := bufio.NewScanner(r)
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		l := s.Text()
		switch {
		case l == "":
			if p.Name != "" {
				if p.Source != "" {
					p.Source += " " + p.Version
				}
				out = append(out, p)
			}
			p = Software{Maker: "Alpine Linux"}
		case strings.HasPrefix(l, "P:"):
			p.Name = l[2:]
		case strings.HasPrefix(l, "V:"):
			p.Version = l[2:]
		case strings.HasPrefix(l, "o:"):
			p.Source = l[2:]
		}
	}
	if p.Name != "" {
		if p.Source != "" {
			p.Source += " " + p.Version
		}
		out = append(out, p)
	}
	return
}

func (f *Facts) String() string {
	return fmt.Sprintf("%d programs, %d open ports, %d settings", len(f.Software), len(f.Ports), len(f.Values))
}

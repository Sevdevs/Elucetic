//go:build linux

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// more reads what the stricter checks look at.
func more(root string, v map[string]string) {
	at := func(p string) string { return filepath.Join(root, p) }
	read := func(p string) (string, bool) { // ok also when it isn't there: then it is empty
		b, err := os.ReadFile(at(p))
		return string(b), err == nil || errors.Is(err, fs.ErrNotExist)
	}
	if s, ok := read("/etc/login.defs"); ok {
		for _, k := range []string{"PASS_MAX_DAYS", "ENCRYPT_METHOD", "UMASK"} {
			v["login:"+strings.ToLower(k)] = ""
			if m := regexp.MustCompile(`(?m)^\s*` + k + `\s+(\S+)`).FindStringSubmatch(s); m != nil {
				v["login:"+strings.ToLower(k)] = strings.ToLower(m[1])
			}
		}
	}
	pam, seen := "", false
	for _, p := range []string{"common-password", "common-auth", "system-auth", "password-auth", "sshd"} {
		s, ok := read("/etc/pam.d/" + p)
		if ok && s != "" {
			seen = true
		}
		for _, l := range strings.Split(s, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") {
				pam += l + "\n"
			}
		}
	}
	if seen {
		v["pam-quality"], v["pam-lock"] = "no", "no"
		if strings.Contains(pam, "pam_pwquality") || strings.Contains(pam, "pam_passwdqc") || strings.Contains(pam, "pam_cracklib") {
			v["pam-quality"] = "yes"
		}
		if strings.Contains(pam, "pam_faillock") || strings.Contains(pam, "pam_tally") || root == "/" && active("fail2ban") {
			v["pam-lock"] = "yes"
		}
	}
	v["mac"] = "off"
	if s, ok := read("/sys/module/apparmor/parameters/enabled"); ok && strings.HasPrefix(s, "Y") {
		v["mac"] = "on"
	}
	if s, ok := read("/sys/fs/selinux/enforce"); ok && strings.HasPrefix(s, "1") {
		v["mac"] = "on"
	}
	if s, ok := read("/proc/mounts"); ok {
		for _, l := range strings.Split(s, "\n") {
			if f := strings.Fields(l); len(f) > 3 && (f[1] == "/tmp" || f[1] == "/dev/shm") {
				v["mount:"+f[1]] = f[3]
			}
		}
	}
	if st, err := os.Stat(at("/tmp")); err == nil {
		v["tmp-sticky"] = map[bool]string{true: "yes", false: "no"}[st.Mode()&os.ModeSticky != 0]
	}
	if root != "/" {
		return
	}
	v["auditd"], v["clock"] = "off", "off"
	if active("auditd") {
		v["auditd"] = "on"
	}
	for _, u := range []string{"systemd-timesyncd", "chrony", "chronyd", "ntp", "ntpd", "ntpsec", "openntpd"} {
		if active(u) {
			v["clock"] = "on"
			break
		}
	}
}

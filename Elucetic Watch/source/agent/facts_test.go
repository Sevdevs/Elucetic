//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, s := range files {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSshdSettings(t *testing.T) {
	const inc = "Include /etc/ssh/sshd_config.d/*.conf\n"
	for name, c := range map[string]struct {
		files map[string]string
		root  string
		pass  string
	}{
		"the first one counts":   {map[string]string{"etc/ssh/sshd_config": "PermitRootLogin no\nPermitRootLogin yes\n"}, "no", ""},
		"an included file first": {map[string]string{"etc/ssh/sshd_config": inc + "PasswordAuthentication no\n", "etc/ssh/sshd_config.d/50.conf": "PasswordAuthentication yes\n"}, "", "yes"},
		"match is for some":      {map[string]string{"etc/ssh/sshd_config": "permitrootlogin=no\nMatch User bob\n  PasswordAuthentication no\n"}, "no", ""},
		"match in an include":    {map[string]string{"etc/ssh/sshd_config": inc + "PermitRootLogin yes\n", "etc/ssh/sshd_config.d/1.conf": "Match User a\nPermitRootLogin no\n"}, "yes", ""},
		"notes and quotes":       {map[string]string{"etc/ssh/sshd_config": "#PermitRootLogin yes\n  PermitRootLogin \"No\" # why\n"}, "no", ""},
	} {
		v := readFacts(tree(t, c.files)).Values
		if v["ssh"] != "yes" || v["ssh:permitrootlogin"] != c.root || v["ssh:passwordauthentication"] != c.pass {
			t.Errorf("%s: %v", name, v)
		}
	}
	// A file that can't be read may hold the value that counts.
	root := tree(t, map[string]string{"etc/ssh/sshd_config": "PermitRootLogin no\n" + inc + "PasswordAuthentication no\n"})
	if err := os.MkdirAll(filepath.Join(root, "etc/ssh/sshd_config.d/x.conf"), 0o755); err != nil { // a folder: reading it fails, also as root
		t.Fatal(err)
	}
	v := readFacts(root).Values
	if _, ok := v["ssh:passwordauthentication"]; ok || v["ssh:permitrootlogin"] != "no" {
		t.Errorf("unreadable include: %v", v)
	}
	// One that includes itself must end.
	readFacts(tree(t, map[string]string{"etc/ssh/sshd_config": "Include sshd_config\n"}))
}

func TestReadsTheRest(t *testing.T) {
	f := readFacts(tree(t, map[string]string{
		"etc/passwd":                         "root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\nbob::1000:1000::/:/bin/sh\n",
		"etc/ufw/ufw.conf":                   "# x\nENABLED=yes\n",
		"etc/apt/apt.conf.d/10periodic":      `APT::Periodic::Unattended-Upgrade "1";`,
		"etc/apt/apt.conf.d/20auto":          `APT::Periodic::Unattended-Upgrade "0";`,
		"run/reboot-required":                "",
		"proc/sys/kernel/randomize_va_space": "2\n",
		"var/lib/dpkg/status":                "Package: curl\nStatus: install ok installed\nMaintainer: Ubuntu Developers <u@x>\nVersion: 8.5\nDescription: a\n Package: not this\n\nPackage: old\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: last\nStatus: hold ok installed\nVersion: 2\n",
		"proc/net/tcp":                       "  sl  local_address rem_address   st\n   0: 0100007F:1538 00000000:0000 0A 0\n   1: 00000000:0016 00000000:0000 0A 0\n   2: 0100007F:1538 0100007F:9999 01 0\n",
		"proc/net/tcp6":                      "  sl\n   0: 00000000000000000000000001000000:0277 0:0 0A 0\n   1: 0000000000000000FFFF00000100007F:0050 0:0 0A 0\n",
	}))
	for k, want := range map[string]string{"uid0": "yes", "nopass": "yes", "firewall": "on", "updates": "off", "restart": "yes", "sysctl:kernel/randomize_va_space": "2", "mode:/etc/passwd": "644", "mode:/etc/shadow": "", "ssh": "no"} {
		if got, ok := f.Values[k]; !ok || got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if len(f.Software) != 2 || f.Software[0] != (Software{Name: "curl", Version: "8.5", Maker: "Ubuntu Developers"}) || f.Software[1].Name != "last" {
		t.Errorf("software: %+v", f.Software)
	}
	want := []Port{{"127.0.0.1", 5432, ""}, {"0.0.0.0", 22, ""}, {"::1", 631, ""}, {"::ffff:127.0.0.1", 80, ""}}
	if len(f.Ports) != len(want) {
		t.Fatalf("ports: %+v", f.Ports)
	}
	for i := range want {
		if f.Ports[i] != want[i] {
			t.Errorf("port %d: %+v, want %+v", i, f.Ports[i], want[i])
		}
	}
	// Nothing there at all: nothing is claimed.
	if v := readFacts(t.TempDir()).Values; v["firewall"] != "" || v["updates"] != "" || v["uid0"] != "" {
		t.Errorf("an empty system: %v", v)
	}
}

func TestPackagesOfOtherLinux(t *testing.T) {
	s, ok := rpmLine("openssl-libs\t1\t3.2.2-6.el9_5.1\tRocky Enterprise Software Foundation\topenssl-3.2.2-6.el9_5.1.src.rpm")
	if !ok || s.Version != "1:3.2.2-6.el9_5.1" || s.Source != "openssl 1:3.2.2-6.el9_5.1" {
		t.Errorf("%+v", s)
	}
	if s, _ := rpmLine("bash\t0\t5.1.8-9.el9\t(none)\tbash-5.1.8-9.el9.src.rpm"); s.Version != "5.1.8-9.el9" || s.Maker != "" || s.Source != "bash 5.1.8-9.el9" {
		t.Errorf("%+v", s)
	}
	l := apkList(strings.NewReader("C:Q1x=\nP:libssl3\nV:3.3.1-r3\no:openssl\nF:lib\nR:x\n\nP:busybox\nV:1.36.1-r29\no:busybox\n"))
	if len(l) != 2 || l[0].Source != "openssl 3.3.1-r3" || l[1].Name != "busybox" {
		t.Errorf("%+v", l)
	}
}

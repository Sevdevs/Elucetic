package linuxweak

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDebCompare(t *testing.T) {
	order := []string{"1.0~~", "1.0~rc1", "1.0", "1.0-1~bpo1", "1.0-1", "1.0-1ubuntu1", "1.0-1ubuntu1.2", "1.0-1ubuntu1.10", "1.0-1ubuntu2", "1.0-2", "1.0a", "1.0+dfsg", "1.0.1", "1.2", "1.10", "2.0", "1:0.1", "2:0"}
	for i, a := range order {
		for j, b := range order {
			if c := DebCompare(a, b); c != sign(i-j) {
				t.Errorf("%s and %s: %d", a, b, c)
			}
		}
	}
	if DebCompare("1.0", "1.0-0") != 0 || DebCompare("01.0", "1.0") != 0 || DebCompare("0:1.0", "1.0") != 0 {
		t.Error("the same")
	}
	if _, err := exec.LookPath("dpkg"); err != nil {
		return
	}
	vs := append(order, "3.0.13-0ubuntu3.18", "3.0.13-0ubuntu3.4", "6.8.0-50.51", "6.8.0-100.100", "2.39-0ubuntu8.6", "9.6p1-3ubuntu13.14", "1.21.1~ubuntu0.24.04.2", "20240203~24.04.1", "0", "5.15.0-1.1~22")
	for _, a := range vs {
		for _, b := range vs {
			op := map[int]string{-1: "lt", 0: "eq", 1: "gt"}[DebCompare(a, b)]
			if exec.Command("dpkg", "--compare-versions", a, op, b).Run() != nil {
				t.Errorf("dpkg says something else about %s and %s than %s", a, b, op)
			}
		}
	}
}

func TestCVSS3(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5, "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0, "rubbish": 0,
		"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H": 5.5, "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L": 3.5,
	} {
		if s := CVSS3(v); s != want {
			t.Errorf("%s: %v, not %v", v, s, want)
		}
	}
}

func TestNotice(t *testing.T) {
	l := Linux{}
	n := func(id, fixed string) string {
		return `{"id":"` + id + `","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}],"database_specific":{"cves_map":{"cves":[{"id":"CVE-2026-1","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"low"}]}]}}},
		{"package":{"ecosystem":"Ubuntu:Pro:24.04:LTS","name":"openssl"},"ranges":[{"events":[{"fixed":"9"}]}],"database_specific":{"cves_map":{"cves":[{"id":"CVE-2026-2"}]}}}]}`
	}
	for _, x := range []string{n("USN-1-1", "3.0-1ubuntu2"), n("USN-1-2", "3.0-1ubuntu3")} {
		if err := l.Notice([]byte(x)); err != nil {
			t.Fatal(err)
		}
	}
	if m := l.Match("ubuntu:24.04", "openssl", "3.0-1ubuntu1"); len(m) != 1 || m[0].Score != 9.8 || m[0].Fixed != "3.0-1ubuntu2" {
		t.Error(m)
	}
	if m := l.Match("ubuntu:24.04", "openssl", "3.0-1ubuntu2"); len(m) != 0 {
		t.Error(m)
	}
	if l.Notice([]byte(n("GHSA-1", "1"))) == nil || l.Notice([]byte("[")) == nil {
		t.Error("something else was taken")
	}
}

// USN-9929-1 finished the fix of a hole, and named it only in its text.
func TestNoticeWithoutNumber(t *testing.T) {
	n := func(id, summary, text string) []byte {
		return []byte(`{"id":"` + id + `","summary":"` + summary + `","details":"` + text + `","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"curl"},"ranges":[{"events":[{"fixed":"8-` + id[4:] + `"}]}],"database_specific":{"cves_map":{"cves":[]}}}]}`)
	}
	l := Linux{}
	_ = l.Notice(n("USN-1-1", "curl regression", "Those updates contained incomplete fixes"))
	_ = l.Notice(n("USN-2-1", "curl vulnerability", "It crashed"))
	_ = l.Notice(n("USN-3-1", "curl regression", "The update broke downloads"))
	_ = l.Notice(n("USN-4-1", "curl update", "New certificates"))
	m := l.Match("ubuntu:24.04", "curl", "7-1")
	if len(m) != 2 || l.Count() != 2 {
		t.Error(m)
	}
}

func TestDebian(t *testing.T) {
	l := Linux{}
	err := l.Debian(strings.NewReader(`{"openssl":{"CVE-2026-1":{"description":"x","releases":{"bookworm":{"status":"resolved","fixed_version":"3.0.15-1~deb12u1","urgency":"high"},"trixie":{"status":"open","urgency":"high"}}},"CVE-2026-2":{"releases":{"bookworm":{"status":"resolved","fixed_version":"0","urgency":"unimportant"}}}},"zlib":{}}`), "bookworm", "12")
	if err != nil {
		t.Fatal(err)
	}
	if m := l.Match("debian:12", "openssl", "3.0.14-1~deb12u2"); len(m) != 1 || m[0].Score != 8 {
		t.Error(m)
	}
	if len(l.Match("debian:12", "openssl", "3.0.15-1~deb12u1")) != 0 {
		t.Error("it has the fix")
	}
}

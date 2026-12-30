package linuxweak

import (
	"bufio"
	"math/rand"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestRpmCompare(t *testing.T) {
	for _, x := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "2.0", -1}, {"2.0.1a", "2.0.1", 1}, {"5.5p10", "5.5p2", 1}, {"10xyz", "10.1xyz", -1}, {"xyz.4", "8", -1},
		{"1.0010", "1.9", 1}, {"1.05", "1.5", 0}, {"1.0~rc1", "1.0", -1}, {"1.0^", "1.0", 1}, {"1.0^git1", "1.0.1", -1}, {"1.0^git1~pre", "1.0^git1", -1}, {"1.0~rc1^git1", "1.0~rc1", 1},
		{"1:3.0.7-24.el9", "1:3.0.7-27.el9", -1}, {"2:1.0-1", "1:9.0-1", 1}, {"0:1.0-1", "1.0-1", 0}, {"5.14.0-503.23.2.el9_5", "5.14.0-503.9.1.el9_5", 1},
	} {
		if c := RpmCompare(x.a, x.b); c != x.want {
			t.Errorf("%s %s: %d", x.a, x.b, c)
		}
		if c := RpmCompare(x.b, x.a); c != -x.want {
			t.Errorf("%s %s: %d", x.b, x.a, c)
		}
	}
}

// Against rpm itself, where there is one.
func TestRpmAgreesWithRpm(t *testing.T) {
	if _, err := exec.LookPath("rpm"); err != nil {
		t.Skip("no rpm")
	}
	r := rand.New(rand.NewSource(1))
	bits := []string{"1", "2", "10", "01", "0", "a", "rc", "el9", ".", ".", ".", "-", "_", "~", "^", "+", "9"}
	var as, bs []string
	for range 3000 {
		mk := func() (s string) {
			for range 1 + r.Intn(6) {
				s += bits[r.Intn(len(bits))]
			}
			return
		}
		a, b := mk(), mk()
		if r.Intn(3) == 0 {
			b = a + b
		}
		as, bs = append(as, a), append(bs, b)
	}
	compared := 0
	for i := 0; i < len(as); i += 300 {
		s := ""
		for j := i; j < i+300; j++ {
			s += `print(rpm.vercmp("` + as[j] + `","` + bs[j] + `").." ")`
		}
		out, err := exec.Command("rpm", "--eval", "%{lua:"+s+"}").Output()
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		sc.Split(bufio.ScanWords)
		for j := i; sc.Scan(); j++ {
			n, _ := strconv.Atoi(sc.Text())
			if strings.Contains(as[j]+bs[j], "-") { // rpm.vercmp takes a dash apart; versions never hold one
				continue
			}
			compared++
			if c := rpmPart(as[j], bs[j]); c != n {
				t.Errorf("%q %q: %d, rpm says %d", as[j], bs[j], c, n)
			}
		}
	}
	if compared < 1000 {
		t.Error("only", compared, "were compared")
	}
}

func TestApkCompare(t *testing.T) {
	order := []string{"0.9-r1", "1.0_alpha1-r0", "1.0_alpha2-r0", "1.0_beta-r0", "1.0_pre1-r0", "1.0_rc1-r0", "1.0-r0", "1.0-r2", "1.0-r10", "1.0_p1-r0", "1.0a-r0", "1.0b-r0", "1.0.1-r0", "1.05-r0", "1.1-r0", "1.2.9-r0", "1.2.11-r0", "3.0.15-r1"}
	for i := range order {
		for j := range order {
			if c := ApkCompare(order[i], order[j]); c != sign(i-j) {
				t.Errorf("%s %s: %d", order[i], order[j], c)
			}
		}
	}
}

func TestOSV(t *testing.T) {
	which := func(e string) string {
		if e == "Rocky Linux:9" {
			return "rocky:9"
		}
		return ""
	}
	n := func(id, eco, pkg, fixed, up string) []byte {
		return []byte(`{"id":"` + id + `","summary":"Important: x","` + up + `":["CVE-2026-1"],"affected":[{"package":{"name":"` + pkg + `","ecosystem":"` + eco + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`)
	}
	l := Linux{}
	for _, b := range [][]byte{
		n("RLSA-1", "Rocky Linux:9", "openssl", "1:3.2.2-6.el9_5.1", "upstream"),
		n("RLSA-2", "Rocky Linux:9", "openssl", "1:3.5.0-2.el9_6", "related"), // later: the first fix counts
		n("RLSA-3", "Rocky Linux:8", "openssl", "1:9-1", "upstream"),
		n("RLSA-4", "Rocky Linux:9", "postgresql", "0:15.10-1.module+el9.5.0+1+a", "upstream"),
		n("RLSA-5", "Rocky Linux:9", "postgresql", "0:16.6-1.module+el9.5.0+1+a", "upstream"),
		n("RLSA-6", "Rocky Linux:9", "postgresql", "0:13.18-1.el9_5", "upstream"),
	} {
		if err := l.OSV(b, which); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct {
		pkg, v, fix string
	}{
		{"openssl", "1:3.2.2-5.el9", "1:3.2.2-6.el9_5.1"}, {"openssl", "1:3.2.2-6.el9_5.1", ""},
		{"postgresql", "0:15.9-1.module+el9.4.0+1+b", "0:15.10-1.module+el9.5.0+1+a"}, {"postgresql", "0:15.10-1.module+el9.5.0+1+a", ""},
		{"postgresql", "0:16.7-1.module+el9.6.0+1+b", ""}, {"postgresql", "0:13.17-1.el9_4", "0:13.18-1.el9_5"}, {"postgresql", "0:13.18-1.el9_5", ""},
	} {
		m := l.Match("rocky:9", x.pkg, x.v)
		if x.fix == "" && len(m) != 0 || x.fix != "" && (len(m) != 1 || m[0].Fixed != x.fix || m[0].Score != 8) {
			t.Errorf("%s %s: %+v", x.pkg, x.v, m)
		}
	}
	if len(l) != 1 {
		t.Error("another release was taken")
	}
}

func TestAlpine(t *testing.T) {
	l := Linux{}
	err := l.Alpine(strings.NewReader(`{"distroversion":"v3.20","reponame":"main","packages":[{"pkg":{"name":"openssl","secfixes":{"3.3.2-r0":["CVE-2024-6119"],"3.3.1-r1":["CVE-2024-4741 GHSA-1"],"0":["CVE-2022-1"]}}},{"pkg":{"name":"x","secfixes":[]}}]}`), "3.20")
	if err != nil {
		t.Fatal(err)
	}
	if m := l.Match("alpine:3.20", "openssl", "3.3.1-r3"); len(m) != 1 || m[0].ID != "CVE-2024-6119" {
		t.Error(m)
	}
	if l.Alpine(strings.NewReader(`{"distroversion":"v3.19","packages":[{"pkg":{}}]}`), "3.20") == nil || l.Alpine(strings.NewReader(`{"packages":{}}`), "3.20") == nil {
		t.Error("a wrong list was taken")
	}
}

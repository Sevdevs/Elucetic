package weak

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.2", "1.2.0", 0}, {"1.10", "1.9", 1}, {"1.1.1k", "1.1.1l", -1}, {"1.1.1k", "1.1.1", 1}, {"3.0.0-beta1", "3.0.0", -1}, {"3.0.0-rc2", "3.0.0-beta9", 1}, {"v2.1", "2.1", 0},
		{"159.0.8154.113", "159.0.8154.79", 1}, {"2.45.0.windows.2", "2.45.0.1", 1}, {"22.01", "24.09", -1}, {"6.11.0", "6.11", 0}, {"17.0.10+7", "17.0.10", 0}, {"1.0.5", "1.1", -1}, {"10.0.26100", "10.0.26100.1", -1}} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("%s and %s: %d", c.a, c.b, got)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("%s and %s the other way: %d", c.a, c.b, got)
		}
	}
}

func list(t *testing.T, items ...string) List {
	t.Helper()
	l := List{}
	if _, err := Read(strings.NewReader(`{"format":"NVD_CVE","vulnerabilities":[`+strings.Join(items, ",")+`]}`), func(h Hole) { l[h.Prog] = append(l[h.Prog], h) }, nil); err != nil {
		t.Fatal(err)
	}
	return l
}

func item(id, conf string) string {
	return `{"cve":{"id":"` + id + `","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"x"}],` + conf + `}}`
}

func cpe(name, rest string) string {
	return `{"vulnerable":true,"criteria":"cpe:2.3:` + name + `"` + rest + `}`
}

func TestRead(t *testing.T) {
	conf := func(op string, nodes ...string) string {
		return `"configurations":[{"operator":"` + op + `","nodes":[{"cpeMatch":[` + strings.Join(nodes, `]},{"cpeMatch":[`) + `]}]}]`
	}
	aff := func(v, p, ver string) string {
		return `"affected":[{"affectedData":[{"vendor":"` + v + `","product":"` + p + `","versions":[` + ver + `]}]}]`
	}
	l := list(t,
		item("CVE-1", conf("OR", cpe("a:7-zip:7-zip:*:*:*:*:*:*:*:*", `,"versionEndExcluding":"24.09"`))),
		item("CVE-2", conf("OR", cpe("a:videolan:vlc_media_player:*:*:*:*:*:android:*:*", `,"versionEndExcluding":"99"`))),
		item("CVE-3", conf("AND", cpe("a:zoom:zoom:*:*:*:*:*:*:*:*", `,"versionEndExcluding":"99"`), `{"vulnerable":false,"criteria":"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"}`)),
		item("CVE-4", conf("OR", cpe("a:putty:putty:*:*:*:*:*:*:*:*", ``))),
		item("CVE-5", conf("OR", cpe("a:mozilla:firefox:*:*:*:*:esr:*:*:*", `,"versionEndExcluding":"140.5"`), cpe("a:mozilla:firefox:*:*:*:*:-:*:*:*", `,"versionEndExcluding":"145.0"`))),
		item("CVE-6", conf("OR", cpe("o:microsoft:windows_11_26h2:*:*:*:*:*:*:x64:*", `,"versionEndExcluding":"10.0.26300.9711"`), cpe("o:microsoft:windows_11_23h2:*:*:*:*:*:*:x64:*", `,"versionEndExcluding":"10.0.22631.6936"`))),
		item("CVE-7", aff("VMware", "Workstation", `{"version":"26H1","status":"affected","lessThan":"26H2","versionType":"custom"}`)),
		item("CVE-8", aff("VMware", "Workstation", `{"version":"25H2","status":"affected","lessThan":"26H1u1","versionType":"custom"}`)),
		item("CVE-9", aff("Microsoft", ".NET 9.0 installed on Windows", `{"version":"9.0.0","status":"affected","lessThan":"9.0.321","versionType":"custom"}`)),
		item("CVE-10", aff("Google", "Chrome", `{"version":"148.0.7778.216","status":"affected","lessThan":"148.0.7778.216","versionType":"custom"}`)),
		item("CVE-11", aff("Docker", "Docker Desktop", `{"version":"4.0.0","status":"unaffected","lessThan":"9","versionType":"semver"}`)),
		strings.Replace(item("CVE-12", conf("OR", cpe("a:7-zip:7-zip:*:*:*:*:*:*:*:*", `,"versionEndExcluding":"99"`))), "Analyzed", "Rejected", 1),
	)
	for _, c := range []struct{ name, version, want string }{
		{"7-Zip 22.01 (x64)", "22.01", "CVE-1"}, {"7-Zip 24.09 (x64)", "24.09", ""}, {"VLC media player", "3.0.1", ""}, {"Zoom Workplace (64-bit)", "5.1", ""}, {"PuTTY release 0.70 (64-bit)", "0.70.0.0", ""},
		{"Mozilla Firefox (x64 en-US)", "144.0", "CVE-5"}, {"Mozilla Firefox (x64 en-US)", "145.0", ""}, {"Mozilla Firefox ESR (x64 en-US)", "140.5.0", ""}, {"Mozilla Firefox ESR (x64 en-US)", "140.4.0", "CVE-5"},
		{"VMware Workstation", "26.0.1", "CVE-7"}, {"VMware Workstation", "26.5.0", ""}, {"VMware Workstation", "26.0.0", "CVE-7 CVE-8"},
		{"Microsoft Windows Desktop Runtime - 9.0.23 (x64)", "9.0.23.36622", ""}, {"Google Chrome", "147.0.1.1", "CVE-10"}, {"Google Chrome", "148.0.7778.216", ""},
		{"Microsoft Edge", "147.0.2", "CVE-10"}, {"Microsoft Edge", "148.0.1", ""}, {"Docker Desktop", "4.2.0", ""},
	} {
		p, v, ok := Lookup(c.name, c.version)
		if !ok {
			t.Errorf("%s isn't in the list", c.name)
			continue
		}
		var got []string
		for _, f := range l.Match(p, v) {
			got = append(got, f.ID)
		}
		if len(got) == 2 && got[0] > got[1] {
			got[0], got[1] = got[1], got[0]
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s %s: %q, not %q", c.name, c.version, s, c.want)
		}
	}
	for v, want := range map[string]int{"10.0.26300.9000": 1, "10.0.26300.9711": 0, "10.0.22631.7000": 0, "10.0.22631.1": 1, "10.0.26100.1": 0} {
		if n := len(l.Match("Windows", v)); n != want {
			t.Errorf("Windows %s: %d", v, n)
		}
	}
}

func TestNamesThatOnlyLookAlike(t *testing.T) {
	for _, n := range []string{"Google Chrome Beta", "Git Extensions 4.2", "Python Launcher", "Microsoft Edge WebView2 Runtime", "7-Zip-Zstandard", "Docker Desktop Helper", "Steam", "Microsoft Visual Studio Code Insiders", "Mozilla Maintenance Service", "Notepad", ""} {
		if p, _, ok := Lookup(n, "1.0"); ok {
			t.Errorf("%q is taken for %s", n, p)
		}
	}
	if _, _, ok := Lookup("Google Chrome", ""); ok {
		t.Error("no version can't be compared")
	}
	if p, v, ok := Lookup("Python 3.12.10 (64-bit)", "3.12.10150.0"); !ok || p != "Python" || v != "3.12.10" {
		t.Error(p, v, ok)
	}
}

// The list that comes with Watch, with weaknesses everybody can look up.
func TestTheRealList(t *testing.T) {
	f, err := os.Open("list.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		prog, version, id, fixed string
		has                      bool
	}{{"WinRAR", "6.11", "CVE-2023-38831", "6.23", true}, {"WinRAR", "7.13", "CVE-2025-8088", "", false}, {"WinRAR", "7.12", "CVE-2025-8088", "7.13", true}, {"7-Zip", "24.08", "CVE-2025-0411", "24.09", true},
		{"PuTTY", "0.80", "CVE-2024-31497", "0.81", true}, {"PuTTY", "0.81", "CVE-2024-31497", "", false}, {"OpenSSL", "1.0.1f", "CVE-2014-0160", "", true}, {"OpenSSL", "1.0.1g", "CVE-2014-0160", "", false}} {
		found := ""
		for _, h := range l.Match(c.prog, c.version) {
			if h.ID == c.id {
				found = "yes " + h.Fixed
			}
		}
		if (found != "") != c.has || c.fixed != "" && found != "yes "+c.fixed {
			t.Errorf("%s %s %s: %q", c.prog, c.version, c.id, found)
		}
	}
	empty := 0
	for _, p := range programs {
		if len(l[p.Name]) == 0 {
			empty++
		}
	}
	if empty > 5 {
		t.Error(fmt.Sprint(empty, " programs have nothing in the list: are their names still right?"))
	}
}

func TestReadRefusesOtherThings(t *testing.T) {
	for _, s := range []string{"", "<html>", "{}", `[]`, `{"vulnerabilities":{}}`, `{"vulnerabilities":[]}`, `{"vulnerabilities":[{"cve":{"id":"CVE-1"}}`} {
		if _, err := Read(strings.NewReader(s), func(Hole) {}, nil); err == nil {
			t.Errorf("%q is taken for the database", s)
		}
	}
}

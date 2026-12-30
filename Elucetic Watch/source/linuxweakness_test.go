package main

import (
	"archive/zip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func ubuntu(sw ...Software) Facts {
	return Facts{OS: "linux", Software: sw, Values: map[string]string{"distro": "ubuntu", "release": "24.04", "codename": "noble"}}
}

func TestLinuxWeaknesses(t *testing.T) {
	h := testHub(t)
	l, err := h.loadLinux()
	if err != nil || l.Count() < 100000 || len(l["ubuntu:24.04"]) < 300 {
		t.Fatal(err, l.Count())
	}
	f := ubuntu(Software{Name: "openssl", Version: "3.0.13-0ubuntu3"}, Software{Name: "libssl3t64", Version: "3.0.13-0ubuntu3", Source: "openssl"}, Software{Name: "nothing-known", Version: "1"},
		Software{Name: "linux-image-6.8.0-31-generic", Version: "6.8.0-31.31", Source: "linux-signed"}, Software{Name: "linux-image-6.8.0-999-generic", Version: "6.8.0-999.999", Source: "linux-signed"},
		Software{Name: "bsdutils", Version: "1:2.39.3-9ubuntu6", Source: "util-linux 2.39.3-9ubuntu6"})
	rows, n := linuxRows(l, map[string]bool{"CVE-2024-6119": true}, &f)
	by := map[string]weakRow{}
	for _, r := range rows {
		by[r.Name] = r
	}
	if n != 6 || by["openssl"].Total < 5 || by["openssl"].Used != 1 || !strings.HasPrefix(by["openssl"].Fix, "3.0.13-0ubuntu3.") || rows[0].Name != "openssl" {
		t.Errorf("%d %+v", n, by["openssl"])
	}
	if _, ok := by["linux"]; ok {
		t.Error("the old kernel beside the new one was counted")
	}
	if _, ok := by["util-linux"]; !ok {
		t.Error("the source package's own version wasn't used")
	}
	for v, want := range map[string]bool{"ubuntu 24.04": true, "ubuntu 19.10": false, "fedora 40": false, "rocky 9.4": true, "sles 15.6": true, "alpine 3.20.3": true, "opensuse-tumbleweed 20261201": true, "alpine edge": false} {
		d, r, _ := strings.Cut(v, " ")
		if (linuxNote(&Facts{Values: map[string]string{"distro": d, "release": r}}) == "") != want {
			t.Error(v)
		}
	}
}

func TestLinuxListIsKeptUpToDate(t *testing.T) {
	h := testHub(t)
	info := h.linuxInfo()
	now := time.Now().UTC().Format(time.RFC3339)
	asked := []string{}
	debian := `{"p0":{}`
	for i := range 150 {
		debian += fmt.Sprintf(`,"pkg%d":{"CVE-2026-%d":{"releases":{"bookworm":{"status":"resolved","fixed_version":"2.0","urgency":"high"}}}}`, i, i)
	}
	broken := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		switch r.URL.Path {
		case "/u/modified_id.csv":
			fmt.Fprintf(w, "%s,USN-9999-1\n%s,UBUNTU-CVE-2026-1\n2020-01-01T00:00:00Z,USN-1-1\n", now, now)
		case "/u/USN-9999-1.json":
			_, _ = w.Write([]byte(`{"id":"USN-9999-1","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"brandnew"},"ranges":[{"events":[{"fixed":"2-1"}]}],"database_specific":{"cves_map":{"cves":[{"id":"CVE-2026-9","severity":[{"type":"Ubuntu","score":"critical"}]}]}}}]}`))
		case "/d":
			if broken {
				_, _ = w.Write([]byte(`{"p":{}}`))
				return
			}
			_, _ = w.Write([]byte(debian + "}"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	a, b := ubuntuNotices, debianTracker
	ubuntuNotices, debianTracker = s.URL+"/u/", s.URL+"/d"
	defer func() { ubuntuNotices, debianTracker = a, b }()
	if err := h.updateLinux(); err != nil || len(asked) != 0 {
		t.Error("nobody here has Linux, so nothing should be asked", asked, err)
	}
	h.devs["u"], h.devs["d"] = &Device{ID: "u", Name: "u", Kind: "agent"}, &Device{ID: "d", Name: "d", Kind: "agent"}
	h.facts["u"] = &record{Facts: ubuntu(Software{Name: "brandnew", Version: "1-1"})}
	h.facts["d"] = &record{Facts: Facts{OS: "linux", Software: []Software{{Name: "pkg7", Version: "1.9"}}, Values: map[string]string{"distro": "debian", "release": "12", "codename": "bookworm"}}}
	if err := h.updateLinux(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(asked, " ") != "/u/modified_id.csv /u/USN-9999-1.json /d" {
		t.Error(asked)
	}
	if n := h.linuxInfo(); !n.At.After(info.At) || n.Count <= info.Count || n.Debian["12"].IsZero() {
		t.Errorf("%+v", n)
	}
	if err := h.Assess(""); err != nil {
		t.Fatal(err)
	}
	if r := h.weak.rows["u"]; len(r) != 1 || r[0].Fix != "2-1" {
		t.Errorf("%+v", r)
	}
	if r := h.weak.rows["d"]; len(r) != 1 || r[0].Holes[0].ID != "CVE-2026-7" {
		t.Errorf("%+v", r)
	}
	if !strings.Contains(titles(h), "brandnew") {
		t.Error("no alert about a critical one", titles(h))
	}
	broken = true
	if h.updateLinux() == nil {
		t.Error("half a list was taken")
	}
}

func TestOtherKindsOfLinux(t *testing.T) {
	h := testHub(t)
	osv := func(id, eco, pkg, fixed string) string {
		return fmt.Sprintf(`{"id":%q,"summary":"Important: x","upstream":["CVE-2026-%s"],"affected":[{"package":{"name":%q,"ecosystem":%q},"ranges":[{"events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, id, id[strings.LastIndexAny(id, ":-")+1:], pkg, eco, fixed)
	}
	pack := func(w http.ResponseWriter, eco string, more ...string) {
		z := zip.NewWriter(w)
		for i := range 60 {
			more = append(more, osv(fmt.Sprintf("N-%d", 1000+i), eco, fmt.Sprint("p", i), "2-1"))
		}
		for i, x := range more {
			f, _ := z.Create(fmt.Sprint(i, ".json"))
			_, _ = f.Write([]byte(x))
		}
		_ = z.Close()
	}
	asked, down := 0, false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if down {
			http.Error(w, "no", 503)
			return
		}
		switch r.URL.Path {
		case "/Rocky Linux/all.zip":
			pack(w, "Rocky Linux:9", osv("RLSA-2026:7", "Rocky Linux:9", "openssl", "1:3.2.2-6.el9_5.1"), osv("RLSA-2026:8", "Rocky Linux:8", "openssl", "1:9-1"))
		case "/Red Hat/all.zip":
			pack(w, "Red Hat:enterprise_linux:9::baseos", osv("RHSA-2026:7", "Red Hat:enterprise_linux:9::baseos", "openssl-libs", "1:3.2.2-6.el9_5.1"), osv("RHSA-2026:9", "Red Hat:enterprise_linux:9::baseos", "openssl", "1:3.2.2-6.el9_5.1"), osv("RHSA-2026:8", "Red Hat:rhel_eus:9.2::baseos", "openssl-libs", "1:9-1"))
		case "/SUSE/all.zip":
			pack(w, "SUSE:Linux Enterprise Module for Basesystem 15 SP6", osv("SUSE-SU-2026:7", "SUSE:Linux Enterprise Module for Basesystem 15 SP6", "openssl-3", "3.1.4-150600.5.7.1"), osv("SUSE-SU-2026:8", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "openssl-3", "9-1"))
		case "/v3.20/main.json", "/v3.20/community.json":
			var ps []string
			for i := range 60 {
				ps = append(ps, fmt.Sprintf(`{"pkg":{"name":"p%d","secfixes":{"2-r0":["CVE-2026-1"]}}}`, i))
			}
			fmt.Fprintf(w, `{"distroversion":"v3.20","packages":[%s,{"pkg":{"name":"openssl","secfixes":{"3.3.2-r0":["CVE-2026-7"]}}}]}`, strings.Join(ps, ","))
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	a, b := osvLists, alpineList
	osvLists, alpineList = s.URL+"/", s.URL+"/"
	defer func() { osvLists, alpineList = a, b }()
	add := func(id, distro, release string, sw ...Software) {
		h.devs[id] = &Device{ID: id, Name: id, Kind: "agent"}
		h.facts[id] = &record{Facts: Facts{OS: "linux", Software: sw, Values: map[string]string{"distro": distro, "release": release}}}
	}
	v := "1:3.2.2-5.el9"
	add("rocky", "rocky", "9.5", Software{Name: "openssl-libs", Version: v, Source: "openssl " + v})
	add("rhel", "rhel", "9.5", Software{Name: "openssl-libs", Version: v, Source: "openssl " + v}, Software{Name: "openssl", Version: v, Source: "openssl " + v})
	add("suse", "sles", "15.6", Software{Name: "libopenssl3", Version: "3.1.4-150600.5.6.1", Source: "openssl-3 3.1.4-150600.5.6.1"})
	add("alpine", "alpine", "3.20.3", Software{Name: "libssl3", Version: "3.3.1-r3", Source: "openssl 3.3.1-r3"})
	note := func(id string) string {
		for _, d := range h.Weak()["devices"].([]weakDevice) {
			if d.Dev == id {
				return d.Note
			}
		}
		return "gone"
	}
	if note("rocky") == "" || !h.listMissing() {
		t.Error("a device without a list must not look safe")
	}
	down = true
	if h.getMissing() || note("rocky") == "" {
		t.Error("the lists could not be reached, and nobody said so")
	}
	if down = false; !h.getMissing() || h.listMissing() || note("rocky") != "" {
		t.Error(note("rocky"), h.weak.err)
	}
	for id, want := range map[string]int{"rocky": 1, "rhel": 2, "suse": 1, "alpine": 1} {
		if r := h.weak.rows[id]; len(r) != 1 || r[0].Total != want || !strings.HasPrefix(r[0].Name, "openssl") {
			t.Errorf("%s: %+v", id, r)
		}
	}
	n := asked
	if h.getMissing(); asked != n || h.updateLinux() != nil || asked != n+0 && asked != n+2 {
		t.Error("fetched again too soon", asked-n)
	}
}

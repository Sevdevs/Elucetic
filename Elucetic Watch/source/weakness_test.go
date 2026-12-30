package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"elucetic-watch/weak"
)

func somePC(software ...string) Facts {
	f := Facts{OS: "windows", Values: map[string]string{"build": "10.0.26300.99999", "edition": "Windows 11 Home 26H2"}}
	for i := 0; i < len(software); i += 2 {
		f.Software = append(f.Software, Software{Name: software[i], Version: software[i+1]})
	}
	return f
}

func TestWeaknessesRaiseOneAlert(t *testing.T) {
	h := hub(t)
	if err := h.TakeFacts(localID, somePC("WinRAR 6.11 (64-bit)", "6.11.0", "Some Tool", "1.0", "Google Chrome", "999.0"), time.Now()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := h.Assess(""); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, a := range h.alerts {
		if a.Rule == "weakness" {
			if n++; a.Sev != sevHigh || a.Count != 1 || !strings.Contains(a.Title, "WinRAR 6.11") {
				t.Errorf("%+v", a)
			}
		}
	}
	if n != 1 {
		t.Fatal(n, "alerts")
	}
	d := h.Weak()["devices"].([]weakDevice)
	if len(d) != 1 || len(d[0].Rows) != 1 || d[0].Checked != 3 || len(d[0].Unchecked) != 1 || d[0].Unchecked[0] != "Some Tool 1.0" {
		t.Fatalf("%+v", d)
	}
	if r := d[0].Rows[0]; r.Used == 0 || weak.Compare(r.Fix, "7.13") < 0 || r.Closes != r.Total {
		t.Errorf("%+v", r)
	}
	if err := h.Accept(localID, "weak:WinRAR 6.11 (64-bit)", "never opened", "Ann"); err != nil {
		t.Fatal(err)
	}
	if a := h.Weak()["devices"].([]weakDevice)[0].Rows[0].Accept; a != "Ann: never opened" {
		t.Error(a)
	}
	_ = h.TakeFacts(localID, somePC("WinRAR 99.0 (64-bit)", "99.0"), time.Now())
	if _ = h.Assess(""); len(h.Weak()["devices"].([]weakDevice)[0].Rows) != 0 {
		t.Error("still there after the update")
	}
}

func TestTheListIsUpdated(t *testing.T) {
	h := hub(t)
	feed := map[string]string{}
	bad := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if m, ok := strings.CutSuffix(name, ".meta"); ok && feed[m] != "" {
			fmt.Fprintf(w, "lastModifiedDate:x\r\nsha256:%X\r\n", sha256.Sum256([]byte(feed[m]+bad)))
		} else if m, ok := strings.CutSuffix(name, ".json.gz"); ok && feed[m] != "" {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			_, _ = z.Write([]byte(feed[m]))
			z.Close()
			_, _ = w.Write(b.Bytes())
		} else {
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	h.weak.feed, h.weak.rest = srv.URL+"/", 0
	entry := func(id, end string) string {
		return `{"cve":{"id":"` + id + `","vulnStatus":"Analyzed","descriptions":[],"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:rarlab:winrar:*:*:*:*:*:*:*:*","versionEndExcluding":"` + end + `"}]}]}]}}`
	}
	_, info, _ := h.loadList()
	_ = writeFile(h.weakFile()+".json", weakList{}) // older than the one that came along: not used
	ids := func() map[string]string {
		l, _, err := h.loadList()
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, f := range l.Match("WinRAR", "1.0") {
			m[f.ID] = f.Fixed
		}
		return m
	}
	fresh := time.Since(info.At) < 7*24*time.Hour
	parts := []string{"modified"}
	if !fresh { // the list that came along is old by now: everything is fetched, and this stand-in is too small to be believed
		for y := firstYear; y <= time.Now().Year(); y++ {
			feed[fmt.Sprint(y)] = `{"vulnerabilities":[` + entry("CVE-9999-1", "99.1") + `]}`
		}
		if err := h.UpdateList(); err == nil || !strings.Contains(err.Error(), "only") {
			t.Error("a list with nearly nothing in it is believed:", err)
		}
		return
	}
	feed[parts[0]] = `{"vulnerabilities":[` + entry("CVE-9999-1", "99.1") + `,` + entry("CVE-2023-38831", "98") + `]}`
	bad = "x"
	if err := h.UpdateList(); err == nil || ids()["CVE-9999-1"] != "" {
		t.Fatal("a damaged download is used", err)
	}
	if h.Weak()["error"] == "" {
		t.Error("nobody is told")
	}
	bad = ""
	if err := h.UpdateList(); err != nil {
		t.Fatal(err)
	}
	if m := ids(); m["CVE-9999-1"] != "99.1" || m["CVE-2023-38831"] != "98" || len(m) < 10 {
		t.Error(len(m), m["CVE-9999-1"], m["CVE-2023-38831"])
	}
	feed["modified"] = `{"vulnerabilities":[` + strings.Replace(entry("CVE-9999-1", "99.1"), "Analyzed", "Rejected", 1) + `]}`
	if err := h.UpdateList(); err != nil || ids()["CVE-9999-1"] != "" {
		t.Error("a weakness that was withdrawn stays", err)
	}
}

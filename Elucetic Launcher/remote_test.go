package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var heard []string // what the small app got

// farAway starts Home, a small app at Watch's port and the door, and gives a browser elsewhere.
func farAway(t *testing.T) (ag *Agent, c *http.Client, base func(int) string) {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "site"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "site", "index.html"), []byte(`<a href="http://127.0.0.1:8795/">{{TOKEN}}</a>`), 0o600)
	ag = NewAgent(App{ID: "home", dir: dir}, []App{{ID: "watch", Name: "Watch", Kind: "native", URL: "http://127.0.0.1:8795/"}, {ID: "respond", URL: "http://127.0.0.1:8775/"}}, Ops{})
	ag.acc.rounds = 1000
	for port, h := range map[string]http.Handler{"8760": ag.Server(), "8795": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Security-Policy", "connect-src http://127.0.0.1:8760")
		b, _ := io.ReadAll(r.Body)
		heard = []string{r.Host, r.Header.Get("Origin"), r.Header.Get("X-Forwarded-For"), string(b)}
		_, _ = io.WriteString(w, `{"link":"http://127.0.0.1:8775/#x"}`)
	})} {
		l, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Skip("port "+port+" is in use: ", err)
		}
		s := &http.Server{Handler: h}
		go func() { _ = s.Serve(l) }()
		t.Cleanup(func() { _ = s.Close() })
	}
	t.Cleanup(ag.door.Close)
	c = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return ag, c, func(p int) string { return fmt.Sprintf("https://127.0.0.1:%d", p+1000) }
}

func (d *Door) pool(t *testing.T) *x509.CertPool {
	b, err := os.ReadFile(filepath.Join(d.dir, "remote-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	c, _ := pem.Decode(b)
	ca, _ := x509.ParseCertificate(c.Bytes)
	p.AddCert(ca)
	return p
}

func TestTheDoor(t *testing.T) {
	ag, c, at := farAway(t)
	if err := ag.door.Set(Remote{On: true, Apps: []string{"watch"}}); err == nil {
		t.Fatal("it opened without sign-in")
	}
	if _, err := net.DialTimeout("tcp", "127.0.0.1:9760", time.Second); err == nil {
		t.Fatal("something listens before it was opened")
	}
	if err := saveTeam(ag.teamDir(), readTeam(ag.teamDir())); err != nil { // as turning on sign-in does
		t.Fatal(err)
	}
	first := readTeam(ag.teamDir()).People[0]
	if _, err := ag.acc.TurnOn(first, "copper lantern orbit fern"); err != nil {
		t.Fatal(err)
	}
	if err := ag.door.Set(Remote{On: true, Apps: []string{"watch"}, Names: []string{"127.0.0.1", "elucetic.lan"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ag.door.certificate(); err != nil {
		t.Fatal(err)
	}
	pool := ag.door.pool(t)
	c.Transport = &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool}}
	do := func(method, url, body string, h map[string]string) (*http.Response, string) {
		t.Helper()
		r, _ := http.NewRequest(method, url, bytes.NewReader([]byte(body)))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range h {
			if k == "Host" {
				r.Host = v
			}
			r.Header.Set(k, v)
		}
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(method, url, err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	home, watch := at(8760), at(8795)

	// A stranger.
	if res, _ := do("GET", home+"/", "", nil); res.StatusCode != 303 || res.Header.Get("Location") != "/signin" {
		t.Error("home:", res.StatusCode, res.Header)
	}
	for _, p := range []string{"/api/state", "/healthz", "/api/x"} {
		if res, b := do("GET", watch+p, "", nil); res.StatusCode != 403 || strings.Contains(b, "link") {
			t.Error("a stranger got through:", p, res.StatusCode, b)
		}
	}
	for _, p := range []string{"/api/session", "/api/stop", "//api/session", "/x/../api/session", "/%2e%2e/api/session", "/api/remote", "/api/remote/set", "/api/signin/off"} {
		if res, b := do("GET", home+p, "", nil); res.StatusCode == 200 || strings.Contains(b, `"app":"home"`) {
			t.Error(p, res.StatusCode, b)
		}
	}
	if res, _ := do("GET", home+"/", "", map[string]string{"Host": "evil.example:9760"}); res.StatusCode != http.StatusMisdirectedRequest {
		t.Error("another name was accepted:", res.StatusCode)
	}

	// Signing in, from the sign-in page of that address.
	res, b := do("POST", home+"/api/signin", fmt.Sprintf(`{"Name":%q,"Password":"copper lantern orbit fern","Next":"%s/"}`, first.Name, watch), map[string]string{"Origin": home, "Sec-Fetch-Site": "same-origin"})
	if !strings.Contains(b, `"ok":true`) || !strings.Contains(b, watch) {
		t.Fatal(res.StatusCode, b)
	}
	ck := res.Header.Get("Set-Cookie")
	if !strings.Contains(ck, "Secure") || !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "SameSite=Strict") {
		t.Error(ck)
	}
	if res, _ := do("POST", home+"/api/signin", `{}`, map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}); res.StatusCode != 403 {
		t.Error("another website could sign in:", res.StatusCode)
	}
	me := map[string]string{"Cookie": strings.Split(ck, ";")[0], "Origin": watch, "X-Forwarded-For": "1.2.3.4"}
	res, b = do("POST", watch+"/api/x", `{"url":"`+watch+`/#a"}`, me)
	if want := []string{"127.0.0.1:8795", "http://127.0.0.1:8795", "", `{"url":"http://127.0.0.1:8795/#a"}`}; !slices.Equal(heard, want) || b != `{"link":"`+at(8775)+`/#x"}` {
		t.Errorf("%q %s", heard, b)
	}
	if v := res.Header.Get("Content-Security-Policy"); v != "connect-src "+home {
		t.Error(v)
	}
	if _, b = do("GET", home+"/", "", me); !strings.Contains(b, watch) || strings.Contains(b, "http://127.0.0.1") {
		t.Error(b)
	}
	// Signed in as the administrator, and still not from here.
	for _, p := range []string{"/api/stop", "/api/remote/set", "/api/signin/off", "/api/update/install", "/api/collect/local"} {
		if res, b := do("POST", home+p, `{}`, me); res.StatusCode != 422 || !strings.Contains(b, "only works on the PC") {
			t.Error(p, res.StatusCode, b)
		}
	}
	if res, _ := do("POST", watch+"/api/local/record", `{}`, me); res.StatusCode != 422 {
		t.Error("record", res.StatusCode)
	}
	// An app that wasn't chosen has no port at all.
	if _, err := net.DialTimeout("tcp", "127.0.0.1:9775", time.Second); err == nil {
		t.Error("Respond is open")
	}
	// Guessing.
	var last int
	for range 30 {
		res, _ := do("POST", home+"/api/signin", `{"Name":"x","Password":"y"}`, map[string]string{"Origin": home, "X-Elucetic-From": "9.9.9.9", fromHeader: "9.9.9.9"})
		last = res.StatusCode
	}
	if last != 429 {
		t.Error("guessing goes on:", last)
	}
	var wrong, many, lied, in bool // Watch reads these lines
	for _, l := range ag.logs {
		wrong = wrong || strings.HasPrefix(l.Text, "Sign-in failed for somebody who isn't in the list from 127.0.0.1: ")
		many = many || l.Text == "Sign-in failed for somebody from 127.0.0.1: too many tries"
		in = in || l.Text == first.Name+" signed in from 127.0.0.1"
		lied = lied || strings.Contains(l.Text, "9.9.9.9")
	}
	if !wrong || !many || !in || lied {
		t.Error("the record doesn't say where they came from:", wrong, many, in, lied, ag.logs)
	}
	// Without sign-in the door is shut.
	if err := ag.acc.TurnOff(first, "copper lantern orbit fern"); err != nil {
		t.Fatal(err)
	}
	if res, _ := do("GET", home+"/", "", nil); res.StatusCode != http.StatusMisdirectedRequest {
		t.Error("open without sign-in:", res.StatusCode)
	}
	ag.door.Refresh()
	if _, err := net.DialTimeout("tcp", "127.0.0.1:9760", time.Second); err == nil {
		t.Error("still listening")
	}
}

func TestTheCertificateVouchesForNothingElse(t *testing.T) {
	ag := NewAgent(App{ID: "home", dir: t.TempDir()}, nil, Ops{})
	d := ag.door
	d.set.Names = []string{"elucetic.firma.co.za", "10.1.2.3"}
	c, err := d.certificate()
	if err != nil {
		t.Fatal(err)
	}
	pool := d.pool(t)
	check := func(n string) error { _, err := c.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: n}); return err }
	for _, n := range []string{"elucetic.firma.co.za", "10.1.2.3"} {
		if err := check(n); err != nil {
			t.Error(n, err)
		}
	}
	// If the key is stolen: it still can't make a certificate for a website.
	d.names, d.cert = nil, nil
	ca, key, _ := d.authority()
	d.set.Names = nil
	for _, n := range []string{"www.google.com", "8.8.8.8", "firma.co.za"} {
		tm := *c.Leaf
		tm.DNSNames, tm.IPAddresses = nil, nil
		if ip := net.ParseIP(n); ip != nil {
			tm.IPAddresses = []net.IP{ip}
		} else {
			tm.DNSNames = []string{n}
		}
		b, err := x509.CreateCertificate(rng{}, &tm, ca, c.Leaf.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		x, _ := x509.ParseCertificate(b)
		if _, err := x.Verify(x509.VerifyOptions{Roots: pool, DNSName: n}); err == nil {
			t.Error("it vouched for", n)
		}
	}
}

type rng struct{}

func (rng) Read(b []byte) (int, error) { return len(b), nil }

func TestOnlyPrivateAddresses(t *testing.T) {
	for a, want := range map[string]bool{"192.168.1.5:9": true, "10.0.0.1:9": true, "[fe80::1%eth0]:9": true, "[fd00::1]:9": true, "[::ffff:10.0.0.1]:9": true, "8.8.8.8:9": false, "[2001:db8::1]:9": false, "[::ffff:8.8.8.8]:9": false, "x": false} {
		if isPrivate(addressOf(a)) != want {
			t.Error(a)
		}
	}
	for _, n := range []string{"a b", "http://x", "x/y", "localhost", "-a", "*.lan", "x\r\ny"} {
		ag := NewAgent(App{ID: "home", dir: t.TempDir()}, nil, Ops{})
		if ag.door.Set(Remote{Names: []string{n}}) == nil {
			t.Error(n)
		}
	}
}

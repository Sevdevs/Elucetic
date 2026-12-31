package main

// Elucetic from other computers. The apps themselves only ever listen on this PC. This
// is the one door in front of them: encrypted, only for addresses on private networks,
// only while sign-in is on, and only when an administrator opened it. Every app gets its
// own port, a thousand higher than on this PC, and what the pages say about
// http://127.0.0.1:8795 is changed on the way to the address the visitor used.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const remoteStep = 1000

var remotePorts = map[string]int{"home": 8760, "offense": 8765, "forensics": 8770, "respond": 8775, "vault": 8780, "console": 8790, "watch": 8795}

// Remote is what the administrator chose; kept in Elucetic Home/remote.json.
type Remote struct {
	On    bool     `json:"on"`
	Apps  []string `json:"apps"`            // which ones, besides Home
	Names []string `json:"names,omitempty"` // other names for this PC, such as elucetic.company.lan
}

type Door struct {
	dir string
	ag  *Agent

	mu    sync.Mutex
	set   Remote
	ls    []net.Listener
	srvs  []*http.Server
	cert  *tls.Certificate
	names []string // what the certificate is for
	err   string
	tries map[string][]time.Time
	shift int // the tests use other ports
}

func newDoor(ag *Agent, dir string) *Door {
	d := &Door{ag: ag, dir: dir, tries: map[string][]time.Time{}, set: Remote{Apps: []string{"watch", "respond", "forensics"}}, shift: remoteStep}
	if b, err := os.ReadFile(filepath.Join(dir, "remote.json")); err == nil {
		_ = json.Unmarshal(b, &d.set)
	}
	return d
}

var reHostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,8}$`)

// Set changes the choice and opens or closes the door.
func (d *Door) Set(r Remote) error {
	if r.On && !d.ag.acc.On() {
		return errors.New("turn on sign-in first: without it, anybody on your network could open everything")
	}
	for _, a := range r.Apps {
		if _, ok := remotePorts[a]; !ok || a == "home" {
			return errors.New("there is no app called " + a)
		}
	}
	names := []string{}
	for _, n := range r.Names {
		if n = strings.ToLower(strings.TrimSpace(n)); n == "" {
			continue
		}
		if _, err := netip.ParseAddr(n); err != nil && !reHostName.MatchString(n) || n == "localhost" {
			return fmt.Errorf("%s can't be a name for this PC", n)
		}
		names = append(names, n)
	}
	if len(names) > 10 {
		return errors.New("ten names at most")
	}
	r.Names = names
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.WriteFile(filepath.Join(d.dir, "remote.json"), b, 0o600); err != nil {
		return err
	}
	d.mu.Lock()
	d.set, d.cert = r, nil
	d.mu.Unlock()
	d.Refresh()
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.On && d.err != "" {
		return errors.New(d.err)
	}
	return nil
}

// Refresh opens or closes the door, so that it is what it should be now.
func (d *Door) Refresh() {
	want := d.ag.acc.On()
	d.mu.Lock()
	defer d.mu.Unlock()
	want = want && d.set.On
	if len(d.ls) > 0 {
		for _, s := range d.srvs {
			_ = s.Close()
		}
		d.ls, d.srvs = nil, nil
	}
	d.err = ""
	if !want {
		return
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return d.certificate() }}
	for _, app := range append([]string{"home"}, d.set.Apps...) {
		p := remotePorts[app]
		l, err := net.Listen("tcp", ":"+strconv.Itoa(p+d.shift))
		if err != nil {
			d.err = fmt.Sprintf("another program already uses port %d, so %s can't be reached from other computers", p+d.shift, app)
			continue
		}
		s := &http.Server{Handler: d.handler(app), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0)}
		d.ls, d.srvs = append(d.ls, l), append(d.srvs, s)
		go func() { _ = s.Serve(tls.NewListener(&privateOnly{Listener: l}, cfg)) }()
	}
}

func (d *Door) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range d.srvs {
		_ = s.Close()
	}
	d.ls, d.srvs = nil, nil
}

// privateOnly hangs up on any address that isn't on a private network, and on one
// address that keeps too many connections open.
type privateOnly struct {
	net.Listener
	mu   sync.Mutex
	open map[string]int
}

const perAddress = 150

type counted struct {
	net.Conn
	once sync.Once
	free func()
}

func (c *counted) Close() error { c.once.Do(c.free); return c.Conn.Close() }

func (l *privateOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		a := addressOf(c.RemoteAddr().String())
		l.mu.Lock()
		if l.open == nil {
			l.open = map[string]int{}
		}
		if !isPrivate(a) || l.open[a] >= perAddress {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open[a]++
		l.mu.Unlock()
		return &counted{Conn: c, free: func() {
			l.mu.Lock()
			if l.open[a]--; l.open[a] <= 0 {
				delete(l.open, a)
			}
			l.mu.Unlock()
		}}, nil
	}
}

func addressOf(s string) string {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return ""
	}
	return a.Addr().Unmap().WithZone("").String()
}

func isPrivate(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast())
}

// ---- the certificate ---------------------------------------------------------------

// myNames are the names and addresses under which others can reach this PC.
func myNames(more []string) (out []string) {
	if h, err := os.Hostname(); err == nil && reHostName.MatchString(strings.ToLower(h)) {
		out = append(out, strings.ToLower(h))
	}
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap().IsPrivate() {
			out = append(out, p.Addr().Unmap().String())
		}
	}
	out = append(out, more...)
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *Door) known(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Contains(d.names, strings.ToLower(host))
}

// certificate gives the one for the names this PC has now.
func (d *Door) certificate() (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := myNames(d.set.Names)
	if d.cert != nil && slices.Equal(now, d.names) && time.Now().Before(d.cert.Leaf.NotAfter.AddDate(0, 0, -7)) {
		return d.cert, nil
	}
	ca, key, err := d.authority()
	if err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Elucetic on this network"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 6, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range now {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	b, err := x509.CreateCertificate(rand.Reader, t, ca, &k.PublicKey, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(b)
	if err != nil {
		return nil, err
	}
	d.names, d.cert = now, &tls.Certificate{Certificate: [][]byte{b, ca.Raw}, PrivateKey: k, Leaf: leaf}
	return d.cert, nil
}

func serial() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)); return n }

// authority is this PC's own certificate maker. A computer that is told to trust it can
// check it really talks to this PC. It can only vouch for private addresses and for
// names that aren't websites, so trusting it opens nothing else.
func (d *Door) authority() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	path := filepath.Join(d.dir, "remote-key.pem")
	if b, err := os.ReadFile(path); err == nil {
		c, rest := pem.Decode(b)
		k, _ := pem.Decode(rest)
		if c != nil && k != nil {
			ca, e1 := x509.ParseCertificate(c.Bytes)
			key, e2 := x509.ParseECPrivateKey(k.Bytes)
			covers := e1 == nil && !slices.ContainsFunc(d.set.Names, func(n string) bool {
				return net.ParseIP(n) == nil && !slices.ContainsFunc(ca.PermittedDNSDomains, func(p string) bool { return n == p || strings.HasSuffix(n, "."+p) })
			})
			if covers && e2 == nil && time.Now().Before(ca.NotAfter.AddDate(0, -7, 0)) {
				return ca, key, nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	host, _ := os.Hostname()
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{Organization: []string{"Elucetic"}, CommonName: "Elucetic on " + host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, PermittedDNSDomainsCritical: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10"} {
		_, n, _ := net.ParseCIDR(p)
		t.PermittedIPRanges = append(t.PermittedIPRanges, n)
	}
	for _, n := range append([]string{strings.ToLower(host)}, "lan", "local", "internal", "home.arpa", "corp", "intranet", "private") {
		if reHostName.MatchString(n) {
			t.PermittedDNSDomains = append(t.PermittedDNSDomains, n)
		}
	}
	for _, n := range d.set.Names {
		if net.ParseIP(n) == nil {
			t.PermittedDNSDomains = append(t.PermittedDNSDomains, n)
		}
	}
	b, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	out := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})...)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(b)
	return ca, k, err
}

// ---- passing on --------------------------------------------------------------------

// Only on the PC itself: what touches that PC, or this door. By app and start of the path.
var hereOnly = map[string][]string{
	"home":  {"/api/session", "/api/remote", "/api/signin/on", "/api/signin/off", "/api/stop", "/api/update/", "/api/apps/start", "/api/collect/", "/api/drives", "/api/open", "/api/backup", "/api/background", "/api/folder"},
	"watch": {"/api/local/", "/api/notify"},
}

const mostText = 48 << 20

func (d *Door) rewriters(host string) (in, out func(string) string) {
	var a, b []string
	name := host
	if strings.Contains(host, ":") { // an IPv6 address
		name = "[" + host + "]"
	}
	for _, p := range remotePorts {
		near, far := fmt.Sprintf("http://127.0.0.1:%d", p), fmt.Sprintf("https://%s:%d", name, p+d.shift)
		for _, f := range []func(string) string{func(s string) string { return s }, url.QueryEscape, func(s string) string { return strings.ReplaceAll(s, "/", `\/`) }} {
			a, b = append(a, f(far), f(near)), append(b, f(near), f(far))
		}
	}
	return strings.NewReplacer(a...).Replace, strings.NewReplacer(b...).Replace
}

// fromHeader says from which computer a request came that the door passed on. Its name is
// another one each time Elucetic starts, so only the door can send it.
var fromHeader = "X-Elucetic-From-" + newToken()

// cameFrom is " from 192.168.0.7", or nothing for this PC itself.
func cameFrom(r *http.Request) string {
	if a, err := netip.ParseAddr(r.Header.Get(fromHeader)); err == nil {
		return " from " + a.String()
	}
	return ""
}

func (d *Door) handler(app string) http.Handler {
	target := fmt.Sprintf("127.0.0.1:%d", remotePorts[app])
	type key struct{}
	rp := &httputil.ReverseProxy{
		Transport:     &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 64, ResponseHeaderTimeout: 10 * time.Minute, DisableCompression: true},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			in, _ := d.rewriters(pr.In.Context().Value(key{}).(string))
			o := pr.Out
			o.URL.Scheme, o.URL.Host, o.Host = "http", target, target
			o.URL.RawQuery = in(pr.In.URL.RawQuery)
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-Ip", "Accept-Encoding"} {
				o.Header.Del(h)
			}
			o.Header.Set("X-Elucetic-Remote", "yes") // somebody at another computer: they have another clipboard, for one
			if app == "home" {
				o.Header.Set(fromHeader, addressOf(pr.In.RemoteAddr))
			}
			for _, h := range []string{"Origin", "Referer"} {
				if v := o.Header.Get(h); v != "" {
					o.Header.Set(h, in(v))
				}
			}
			// What was typed or pasted from the address bar becomes the address as it is on this PC.
			if strings.HasPrefix(o.Header.Get("Content-Type"), "application/json") && o.ContentLength > 0 && o.ContentLength < 4<<20 {
				if b, err := io.ReadAll(io.LimitReader(o.Body, 4<<20)); err == nil {
					b = []byte(in(string(b)))
					o.Body, o.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
					o.Header.Set("Content-Length", strconv.Itoa(len(b)))
				}
			}
		},
		ModifyResponse: func(res *http.Response) error {
			_, out := d.rewriters(res.Request.Context().Value(key{}).(string))
			for _, h := range []string{"Location", "Content-Security-Policy", "Access-Control-Allow-Origin"} {
				if v := res.Header.Get(h); v != "" {
					res.Header.Set(h, out(v))
				}
			}
			cs := res.Header["Set-Cookie"]
			for i := range cs {
				if !strings.Contains(strings.ToLower(cs[i]), "; secure") {
					cs[i] += "; Secure"
				}
			}
			ct := res.Header.Get("Content-Type")
			isText := strings.HasPrefix(ct, "text/html") || strings.Contains(ct, "javascript") || strings.HasPrefix(ct, "application/json") || strings.HasPrefix(ct, "text/css")
			if !isText || res.Header.Get("Content-Encoding") != "" || res.ContentLength > mostText || res.StatusCode == http.StatusPartialContent || res.Header.Get("Content-Disposition") != "" || res.Request.Method == http.MethodHead {
				return nil
			}
			b, err := io.ReadAll(io.LimitReader(res.Body, mostText+1))
			if err != nil {
				return err
			}
			if len(b) > mostText { // too long to change: pass it on as it is
				rest := res.Body
				res.Body = struct {
					io.Reader
					io.Closer
				}{io.MultiReader(bytes.NewReader(b), rest), rest}
				return nil
			}
			_ = res.Body.Close()
			b = []byte(out(string(b)))
			res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			res.Header.Set("Content-Length", strconv.Itoa(len(b)))
			res.Header.Del("ETag") // the text depends on the address
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			http.Error(w, "This part of Elucetic isn't running now.", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil || !d.known(host) || !d.ag.acc.On() { // another name: a website that points its name at this PC
			http.Error(w, "Use this PC's own name or address.", http.StatusMisdirectedRequest)
			return
		}
		if r.Header.Get("Upgrade") != "" { // no app uses it
			http.Error(w, "not here", http.StatusBadRequest)
			return
		}
		if app == "home" && r.URL.Path == "/elucetic.crt" {
			d.mu.Lock()
			ca, _, err := d.authority()
			d.mu.Unlock()
			if err != nil {
				http.Error(w, "there is none", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="elucetic.crt"`)
			_, _ = w.Write(ca.Raw)
			return
		}
		clean := r.URL.Path
		if strings.Contains(clean, "//") || strings.Contains(clean, "/.") || strings.Contains(clean, "%") || strings.Contains(clean, `\`) {
			clean = "/api/session" // no app has such paths; don't let one slip past the list below
			if app != "home" {
				http.NotFound(w, r)
				return
			}
		}
		for _, p := range hereOnly[app] {
			if strings.HasPrefix(clean, p) {
				writeJSON(w, 422, map[string]any{"ok": false, "error": "this only works on the PC that Elucetic runs on"})
				return
			}
		}
		// The apps check this themselves as well. Here it keeps a stranger from talking to them at all.
		if open := clean == "/" || clean == "/favicon.ico" || strings.HasPrefix(clean, "/shell/") || strings.HasPrefix(clean, "/static/"); app != "home" && !open {
			if p, ok := d.ag.person(r); !ok || !d.ag.mayOpen(p, app) && strings.HasPrefix(clean, "/healthz") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(map[bool]int{true: http.StatusUnauthorized, false: http.StatusForbidden}[app == "forensics" || app == "offense"]) // what each app's page expects
				_, _ = io.WriteString(w, `{"ok":false,"error":"sign in to Elucetic first","detail":"Sign in to Elucetic first."}`)
				return
			}
		}
		if app == "home" && r.URL.Path == "/api/signin" && d.tooFast(addressOf(r.RemoteAddr)) {
			d.ag.Log("bad", "Sign-in failed for somebody from %s: too many tries", addressOf(r.RemoteAddr))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "too many tries from this computer: wait a minute"})
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), key{}, strings.ToLower(host))))
	})
}

// tooFast: twenty sign-ins a minute from one address is a program, not a person.
func (d *Door) tooFast(a string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if len(d.tries) > 5000 {
		d.tries = map[string][]time.Time{}
	}
	l := slices.DeleteFunc(d.tries[a], func(t time.Time) bool { return now.Sub(t) > time.Minute })
	if len(l) >= 20 {
		d.tries[a] = l
		return true
	}
	d.tries[a] = append(l, now)
	return false
}

// State is what the page shows.
func (d *Door) State() map[string]any {
	c, cerr := d.certificate()
	wall := d.ag.ops.FirewallOpen != nil && d.ag.ops.FirewallOpen()
	d.mu.Lock()
	defer d.mu.Unlock()
	links := []string{}
	for _, n := range d.names {
		if strings.Contains(n, ":") {
			continue // IPv6 addresses change and nobody types them
		}
		links = append(links, fmt.Sprintf("https://%s:%d/", n, remotePorts["home"]+d.shift))
	}
	out := map[string]any{"on": d.set.On, "open": len(d.ls) > 0, "apps": d.set.Apps, "names": d.set.Names, "links": links, "error": d.err, "firewall": wall, "windows": d.ag.ops.Firewall != nil}
	if cerr != nil {
		out["error"] = "The certificate could not be made: " + cerr.Error()
	} else {
		s := sha256.Sum256(c.Certificate[1])
		h := strings.ToUpper(hex.EncodeToString(s[:]))
		var p []string
		for i := 0; i < len(h); i += 2 {
			p = append(p, h[i:i+2])
		}
		out["print"] = strings.Join(p, ":")
	}
	return out
}

func (d *Door) routes(api func(path, method string, fn func(http.ResponseWriter, *http.Request))) {
	api("/api/remote", http.MethodGet, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, d.State()) })
	api("/api/remote/firewall", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Open bool }
		if !readJSON(w, r, &q) {
			return
		}
		if err := d.setFirewall(q.Open); err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		p, _ := d.ag.person(r)
		d.ag.Log("ok", "%s %s Windows Firewall for Elucetic", p.Name, map[bool]string{true: "opened", false: "closed"}[q.Open])
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/remote/set", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var q Remote
		if !readJSON(w, r, &q) {
			return
		}
		if err := d.Set(q); err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		p, _ := d.ag.person(r)
		if q.On {
			d.ag.Log("ok", "%s opened Elucetic to other computers on the network", p.Name)
		} else {
			d.ag.Log("ok", "%s closed Elucetic to other computers", p.Name)
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
}

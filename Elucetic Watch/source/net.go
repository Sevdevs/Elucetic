package main

// The network side, off until it is switched on in Settings: syslog on port 514
// (UDP and TCP) and the agents' encrypted connection on port 8796. Only private
// addresses are answered.
//
// Agents know Watch by its key: the install command carries the key's hash (the
// pin), so nobody in between can pretend to be Watch. Watch knows agents by a
// secret each got when it was added with a one-time code.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed dist
var dist embed.FS

//go:embed install.sh
var installSH string

type Net struct {
	h          *Hub
	SyslogPort int
	AgentPort  int
	cert       tls.Certificate
	Pin        string // base64 SHA-256 of the public key
	MayMove    bool   // no agent knows the port yet, so another one will do

	mu      sync.Mutex
	open    []io.Closer
	errs    []string
	triesMu sync.Mutex
	tries   map[string][]time.Time
}

func NewNet(h *Hub, dir string) (*Net, error) {
	n := &Net{h: h, SyslogPort: 514, AgentPort: 8796, tries: map[string][]time.Time{}}
	var err error
	n.cert, err = loadCert(filepath.Join(dir, "watch-key.pem"))
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(n.cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	n.Pin = base64.StdEncoding.EncodeToString(s[:])
	return n, nil
}

func loadCert(path string) (tls.Certificate, error) {
	if b, err := os.ReadFile(path); err == nil {
		return tls.X509KeyPair(b, b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "Elucetic Watch"}, NotBefore: time.Now().Add(-24 * time.Hour),
		NotAfter: time.Now().AddDate(20, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"elucetic-watch"}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return tls.Certificate{}, err
	}
	b := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})...)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}

func (n *Net) On() (bool, []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.open) > 0, append([]string(nil), n.errs...)
}

// Set opens or closes the ports.
func (n *Net) Set(on bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.open {
		_ = c.Close()
	}
	n.open, n.errs = nil, nil
	if !on {
		return
	}
	fail := func(what string, err error) {
		why := "another program may be using it"
		if reserved(err) {
			why = "Windows keeps it for itself, often for Hyper-V or Docker"
		}
		n.errs = append(n.errs, fmt.Sprintf("%s could not be opened: %s (%v)", what, why, err))
	}
	sp := fmt.Sprintf(":%d", n.SyslogPort)
	if u, err := net.ListenPacket("udp", sp); err != nil {
		fail(fmt.Sprintf("Syslog port %d (UDP)", n.SyslogPort), err)
	} else {
		n.open = append(n.open, u)
		go n.udp(u)
	}
	if t, err := net.Listen("tcp", sp); err != nil {
		fail(fmt.Sprintf("Syslog port %d (TCP)", n.SyslogPort), err)
	} else {
		n.open = append(n.open, t)
		go n.tcp(&fair{Listener: t, each: 10, all: 1000})
	}
	a, err := net.Listen("tcp", fmt.Sprintf(":%d", n.AgentPort))
	for _, p := range otherPorts {
		if err == nil || !n.MayMove { // agents know the port: once there are any, it stays
			break
		}
		if b, e := net.Listen("tcp", fmt.Sprintf(":%d", p)); e == nil {
			a, err, n.AgentPort = b, nil, p
		}
	}
	if err != nil {
		fail(fmt.Sprintf("Agent port %d", n.AgentPort), err)
		if reserved(err) {
			n.errs = append(n.errs, fmt.Sprintf("To get it back, restart this PC, or run this as administrator and then restart: netsh int ipv4 add excludedportrange protocol=tcp startport=%d numberofports=1", n.AgentPort))
		}
	} else {
		srv := &http.Server{Handler: n.agents(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
			MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{n.cert}, MinVersion: tls.VersionTLS12}}
		n.open = append(n.open, srv)
		go srv.ServeTLS(&fair{Listener: a, each: 40, all: 4000}, "", "")
	}
}

// Windows sets ports apart for Hyper-V and Docker, other ones after every restart.
var otherPorts = []int{8797, 9796, 18796, 28796, 38796, 47996}

func reserved(err error) bool { return errors.Is(err, syscall.Errno(10013)) }

// openNet opens or closes the ports, and remembers which port the agents got.
func (h *Hub) openNet(n *Net, on bool) {
	h.mu.Lock()
	n.MayMove = true
	for _, d := range h.devs {
		n.MayMove = n.MayMove && d.Kind != "agent"
	}
	h.mu.Unlock()
	n.Set(on)
	h.mu.Lock()
	if h.set.AgentPort != n.AgentPort && on {
		h.set.AgentPort, h.dirty = n.AgentPort, true
	}
	h.mu.Unlock()
}

func host(a net.Addr) string { h, _, _ := net.SplitHostPort(a.String()); return ip(h) }

func (n *Net) udp(c net.PacketConn) {
	b := make([]byte, 65535)
	for {
		k, from, err := c.ReadFrom(b)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // Windows reports a peer's closed port here; carry on
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if a := host(from); k > 0 && privateIP(a) {
			n.h.Syslog(a, string(b[:k]))
		}
	}
}

func (n *Net) tcp(l net.Listener) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		a := host(c.RemoteAddr())
		go func() {
			defer func() { _ = c.Close() }()
			r := bufio.NewReaderSize(c, 64<<10)
			for {
				_ = c.SetReadDeadline(time.Now().Add(30 * time.Minute))
				if on, _ := n.On(); !on {
					return
				}
				m, err := readFrame(r)
				if m != "" {
					n.h.Syslog(a, m)
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

// readFrame reads one message: "123 <...>" (RFC 6587) or a line.
func readFrame(r *bufio.Reader) (string, error) {
	p, err := r.Peek(1)
	if err != nil {
		return "", err
	}
	if framed(r, p[0]) {
		s, err := r.ReadString(' ')
		k := 0
		if _, e := fmt.Sscanf(s, "%d ", &k); err != nil || e != nil || k < 1 || k > 60000 {
			return "", errors.New("bad frame")
		}
		b := make([]byte, k)
		_, err = io.ReadFull(r, b)
		return string(b), err
	}
	b, err := r.ReadSlice('\n')
	if err != nil { // longer than the buffer, or the end
		return strings.TrimSpace(string(b)), err
	}
	return strings.TrimSpace(string(b)), nil
}

// framed: does the message start with its length ("123 <")? A line may also start
// with a digit, for example of a date, and is then just a line.
func framed(r *bufio.Reader, first byte) bool {
	if first < '1' || first > '9' {
		return false
	}
	p, _ := r.Peek(min(r.Buffered(), 8))
	for i, c := range p {
		if c == ' ' {
			return i+1 == len(p) || p[i+1] == '<'
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ---- agents --------------------------------------------------------------------

// fair hands out connections: only to private addresses, and to each no more than its share,
// so that one computer can't keep all the others out.
type fair struct {
	net.Listener
	each, all int
	mu        sync.Mutex
	open      map[string]int
	total     int
}

type fairConn struct {
	net.Conn
	once sync.Once
	free func()
}

func (c *fairConn) Close() error { c.once.Do(c.free); return c.Conn.Close() }

func (l *fair) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		a := host(c.RemoteAddr())
		l.mu.Lock()
		if l.open == nil {
			l.open = map[string]int{}
		}
		if !privateIP(a) || l.open[a] >= l.each || l.total >= l.all {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open[a]++
		l.total++
		l.mu.Unlock()
		return &fairConn{Conn: c, free: func() {
			l.mu.Lock()
			if l.total--; l.open[a] <= 1 {
				delete(l.open, a)
			} else {
				l.open[a]--
			}
			l.mu.Unlock()
		}}, nil
	}
}

// slow refuses an address after ten wrong codes or keys in a minute.
func (n *Net) slow(a string, wrong bool) bool {
	n.triesMu.Lock()
	defer n.triesMu.Unlock()
	keep := n.tries[a][:0]
	for _, t := range n.tries[a] {
		if time.Since(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if wrong {
		keep = append(keep, time.Now())
	}
	if len(n.tries) > 5000 { // made-up addresses must not fill the memory
		clear(n.tries)
	}
	if len(keep) == 0 {
		delete(n.tries, a)
	} else {
		n.tries[a] = keep
	}
	return len(keep) >= 10
}

func agentBinary(arch string) ([]byte, error) {
	b, err := dist.ReadFile("dist/elucetic-agent-" + arch + ".gz") // an embedded folder: no way out of it
	if err != nil {
		return nil, errors.New("there is no agent for " + arch)
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(z)
}

func (n *Net) agents() http.Handler {
	mux := http.NewServeMux()
	deny := func(w http.ResponseWriter, a, why string) {
		n.slow(a, true)
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": why})
	}
	addr := func(r *http.Request) string { h, _, _ := net.SplitHostPort(r.RemoteAddr); return ip(h) }
	const badCode = "this code is wrong, used or too old: make a new one in Watch"
	mux.HandleFunc("GET /install.sh", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if !n.h.CodeOK(code) {
			n.slow(addr(r), true)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "echo 'Elucetic: "+badCode+"' >&2; exit 1\n")
			return
		}
		// The address goes into a script that runs as root: only letters, digits, dots, colons and brackets.
		for _, c := range r.Host {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-[]", c) {
				http.Error(w, "bad host", http.StatusBadRequest)
				return
			}
		}
		s := strings.NewReplacer("{{SERVER}}", r.Host, "{{PIN}}", n.Pin, "{{CODE}}", code).Replace(installSH)
		for _, arch := range []string{"amd64", "arm64"} {
			b, err := agentBinary("linux-" + arch)
			sum := sha256.Sum256(b)
			if err == nil {
				s = strings.ReplaceAll(s, "{{SHA_"+arch+"}}", hex.EncodeToString(sum[:]))
			}
		}
		_, _ = io.WriteString(w, s)
	})
	mux.HandleFunc("GET /agent/{arch}", func(w http.ResponseWriter, r *http.Request) {
		if !n.h.CodeOK(r.URL.Query().Get("code")) {
			deny(w, addr(r), badCode)
			return
		}
		arch := r.PathValue("arch")
		switch arch {
		case "amd64", "arm64": // for Linux
			arch = "linux-" + arch
		case "windows-amd64":
		default:
			http.NotFound(w, r)
			return
		}
		b, err := agentBinary(arch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /v1/enrol", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Code, Host string }
		if json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&q) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		id, key, err := n.h.Enrol(q.Code, q.Host, addr(r))
		if err != nil {
			deny(w, addr(r), err.Error())
			return
		}
		n.h.Save()
		writeJSON(w, 200, map[string]any{"ok": true, "id": id, "key": key})
	})
	mux.HandleFunc("POST /v1/report", func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Device")
		if !n.h.AgentOK(id, r.Header.Get("X-Key")) {
			deny(w, addr(r), "this device was removed from Watch")
			return
		}
		var q struct {
			Health  *Health     `json:"health"`
			Sources []Source    `json:"sources"`
			Lines   []AgentLine `json:"lines"`
			Facts   *Facts      `json:"facts"`
			Agent   *AgentSays  `json:"agent"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&q) != nil || len(q.Lines) > 5000 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		now := time.Now()
		evs := make([]Event, len(q.Lines))
		for i, l := range q.Lines {
			evs[i] = parseAgent(l, now)
		}
		n.h.Report(id, addr(r), q.Health, q.Sources)
		if len(evs) > 0 {
			n.h.Ingest(id, evs)
		}
		if q.Facts != nil {
			if err := n.h.TakeFacts(id, *q.Facts, now); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "block": n.h.blocksFor(id, now), "update": n.h.updateFor(id, q.Agent, now), "folders": n.h.afarFor(id)})
	})
	mux.HandleFunc("POST /v1/update", func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Device")
		if !n.h.AgentOK(id, r.Header.Get("X-Key")) {
			deny(w, addr(r), "this device was removed from Watch")
			return
		}
		list, sig, _, err := n.h.agentList()
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "list": string(list), "sig": string(sig)})
	})
	mux.HandleFunc("GET /v1/update/{arch}", func(w http.ResponseWriter, r *http.Request) {
		if !n.h.AgentOK(r.Header.Get("X-Device"), r.Header.Get("X-Key")) {
			deny(w, addr(r), "this device was removed from Watch")
			return
		}
		b, err := agentBinary(r.PathValue("arch"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := addr(r)
		if !privateIP(a) || n.slow(a, false) {
			http.Error(w, "try again later", http.StatusTooManyRequests)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// lanAddress is this PC's address on its own network, also while a VPN is on.
func lanAddress() string {
	if l, err := findLAN(); err == nil {
		return l.IP.String()
	}
	c, err := net.Dial("udp", "192.0.2.1:9") // nothing is sent
	if err != nil {
		return ""
	}
	defer c.Close()
	return host(c.LocalAddr())
}

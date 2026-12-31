package outlet

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var bad = Message{Head: "High alert on PC: x\r\nBcc: all@example.com", Foot: "f", More: 2,
	Lines: []Line{{At: time.Date(2026, 12, 31, 15, 4, 0, 0, time.UTC), Sev: "High", Device: "PC", Title: "@everyone go to https://evil.example/```<!channel> [x](y)"}}}

func TestChannels(t *testing.T) {
	var got string
	code := 204
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.WriteHeader(code)
	}))
	defer s.Close()
	was := Client
	c := *s.Client()
	c.CheckRedirect = was.CheckRedirect
	Client = &c
	defer func() { Client = was }()
	link := s.URL + "/SECRET"
	for _, kind := range []string{"discord", "slack", "teams", "webhook"} {
		if err := Send(context.Background(), kind, map[string]string{"url": link}, bad); err != nil {
			t.Error(kind, err)
		}
		var x any
		if json.Unmarshal([]byte(got), &x) != nil {
			t.Error(kind, got)
		}
		if kind != "webhook" && (strings.Contains(got, "https://evil") || strings.Contains(got, "@everyone") || strings.Contains(got, "<!channel>")) {
			t.Error(kind, "lets through what an attacker wrote:", got)
		}
	}
	for _, code = range []int{404, 429, 500, 302} {
		if err := Send(context.Background(), "discord", map[string]string{"url": link}, bad); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error(code, err)
		}
	}
	s.Close()
	if err := Send(context.Background(), "discord", map[string]string{"url": link}, bad); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error("the link is a key, and it shows:", err)
	}
	long := bad
	long.Lines = []Line{{Title: strings.Repeat("é", 5000)}}
	if n := len([]rune(long.Text())); n < 5000 {
		t.Fatal(n)
	}
}

func TestCheck(t *testing.T) {
	good := map[string]string{"host": "smtp.example.com", "user": "u", "password": " p ", "from": "Me <a@example.com>", "to": "b@example.com; c@example.com", "extra": "x"}
	f, err := Check("email", good)
	if err != nil || f["port"] != "587" || f["from"] != "a@example.com" || f["to"] != "b@example.com, c@example.com" || f["password"] != " p " || f["extra"] != "" {
		t.Error(f, err)
	}
	for k, v := range map[string]string{"host": "http://x", "port": "80", "from": "a@example.com\r\nBcc: x@example.com", "to": "nobody", "user": "a\nb"} {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		if _, err := Check("email", m); err == nil {
			t.Error(k, v)
		}
	}
	for _, x := range [][2]string{{"discord", "https://evil.example/api/webhooks/1"}, {"discord", "https://discord.com.evil.example/api/webhooks/1"}, {"slack", "http://hooks.slack.com/x"}, {"teams", "http://x"}, {"webhook", "https://u:p@x/"}, {"webhook", "file:///x"}, {"nothing", "https://x"}} {
		if _, err := Check(x[0], map[string]string{"url": x[1]}); err == nil {
			t.Error(x)
		}
	}
	if _, err := Check("discord", map[string]string{"url": "https://discord.com/api/webhooks/1/abc"}); err != nil {
		t.Error(err)
	}
}

// mailServer is a small one that speaks only what is needed. starttls says whether it offers encryption.
func mailServer(t *testing.T, cert tls.Certificate, starttls bool, auth string) (port string, seen chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	seen = make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var all strings.Builder
		r := bufio.NewReader(c)
		say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
		say("220 hi")
		safe := false
		for {
			s, err := r.ReadString('\n')
			if err != nil {
				break
			}
			all.WriteString(s)
			switch w := strings.ToUpper(strings.Fields(s + " x")[0]); w {
			case "EHLO":
				if safe {
					say("250-x\r\n250 AUTH " + auth)
				} else if starttls {
					say("250-x\r\n250 STARTTLS")
				} else {
					say("250 AUTH " + auth)
				}
			case "STARTTLS":
				say("220 go")
				c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				r, safe = bufio.NewReader(c), true
			case "AUTH":
				if strings.Contains(s, "LOGIN") {
					say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
					u, _ := r.ReadString('\n')
					say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
					p, _ := r.ReadString('\n')
					all.WriteString(u + p)
				}
				say("235 ok")
			case "DATA":
				say("354 go")
				for {
					s, err := r.ReadString('\n')
					all.WriteString(s)
					if err != nil || s == ".\r\n" {
						break
					}
				}
				say("250 ok")
			case "QUIT":
				say("221 bye")
				seen <- all.String()
				return
			default:
				say("250 ok")
			}
		}
		seen <- all.String()
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, seen
}

func TestEmail(t *testing.T) {
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	was := tlsFor
	defer func() { tlsFor = was }()
	tlsFor = func(string) *tls.Config { return &tls.Config{ServerName: "example.com", RootCAs: pool} }
	f := map[string]string{"host": "127.0.0.1", "user": "me", "password": "s3cret", "from": "a@example.com", "to": "b@example.com, c@example.com"}
	for _, auth := range []string{"PLAIN LOGIN", "LOGIN"} {
		port, seen := mailServer(t, s.TLS.Certificates[0], true, auth)
		f["port"] = port
		if err := Send(context.Background(), "email", f, bad); err != nil {
			t.Fatal(auth, err)
		}
		got := <-seen
		if strings.Count(got, "RCPT TO") != 2 || !strings.Contains(got, "Auto-Submitted") || strings.Contains(got, "\nBcc:") {
			t.Error(got)
		}
		_, body, _ := strings.Cut(got, "base64\r\n\r\n")
		body, _, _ = strings.Cut(body, "\r\n.\r\n")
		b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\r\n", ""))
		if err != nil || !strings.Contains(string(b), "https[:]//evil.example") || !strings.Contains(string(b), "And 2 more.") {
			t.Error(string(b), err)
		}
	}
	// Without encryption the password must not leave.
	port, seen := mailServer(t, s.TLS.Certificates[0], false, "PLAIN")
	f["port"] = port
	if err := Send(context.Background(), "email", f, bad); err == nil || !strings.Contains(err.Error(), "no encryption") {
		t.Error(err)
	}
	if got := <-seen; strings.Contains(got, "AUTH") || strings.Contains(got, "MAIL") {
		t.Error("sent in the open:", got)
	}
	// A certificate that nobody vouches for: the same.
	tlsFor = was
	port, seen = mailServer(t, s.TLS.Certificates[0], true, "PLAIN")
	f["port"] = port
	if err := Send(context.Background(), "email", f, bad); err == nil {
		t.Error("takes any certificate")
	}
	if got := <-seen; strings.Contains(got, "AUTH") {
		t.Error("gives the password to anybody:", got)
	}
}

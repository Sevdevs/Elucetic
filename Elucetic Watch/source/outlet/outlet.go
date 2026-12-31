// Package outlet sends messages about alerts to people who aren't at the screen: by email,
// or to a channel of Discord, Slack or Teams. It only sends. Text from alerts can hold what
// an attacker wrote, so it goes out as plain words: no mentions, and no links that work.
package outlet

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// Line is one alert, or whatever else is told.
type Line struct {
	At     time.Time `json:"at"`
	Sev    string    `json:"severity"`
	Device string    `json:"device"`
	Title  string    `json:"title"`
}

// Message is what goes out. Head is one line.
type Message struct {
	Head  string `json:"head"`
	Lines []Line `json:"alerts"`
	More  int    `json:"more"` // that many aren't listed
	Foot  string `json:"foot"`
}

// Kinds: what there is, and what each needs.
var Kinds = []Kind{
	{"email", "Email", "", []string{"host", "port", "user", "password", "from", "to"}},
	{"discord", "Discord", "https://discord.com/api/webhooks/", []string{"url"}},
	{"slack", "Slack", "https://hooks.slack.com/", []string{"url"}},
	{"teams", "Microsoft Teams", "https://", []string{"url"}},
	{"webhook", "Another program (JSON)", "https://", []string{"url"}},
}

type Kind struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Starts string   `json:"starts"` // how its link has to begin
	Needs  []string `json:"needs"`
}

func find(id string) *Kind {
	for i := range Kinds {
		if Kinds[i].ID == id {
			return &Kinds[i]
		}
	}
	return nil
}

// Check says what is wrong with the settings, and gives back only what the kind needs.
func Check(kind string, f map[string]string) (map[string]string, error) {
	k := find(kind)
	if k == nil {
		return nil, errors.New("choose where to send to")
	}
	out := map[string]string{}
	for _, n := range k.Needs {
		v := f[n]
		if n != "password" {
			v = strings.TrimSpace(v)
		}
		if len(v) > 2000 || strings.ContainsAny(v, "\r\n\x00") {
			return nil, errors.New("one of these is too long, or has a line break in it")
		}
		out[n] = v
	}
	if kind != "email" {
		u, err := url.Parse(out["url"])
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || !strings.HasPrefix(out["url"], k.Starts) {
			return nil, fmt.Errorf("the link has to start with %s", k.Starts)
		}
		return out, nil
	}
	if out["host"] == "" || strings.ContainsAny(out["host"], "/:@ ") {
		return nil, errors.New("the mail server is a name such as smtp.example.com")
	}
	if out["port"] == "" {
		out["port"] = "587"
	}
	if p := out["port"]; p != "587" && p != "465" && p != "25" && p != "2525" {
		return nil, errors.New("the port is 587 or 465 for nearly every mail server")
	}
	if a, err := mail.ParseAddress(out["from"]); err != nil {
		return nil, errors.New("the sender isn't an email address")
	} else {
		out["from"] = a.Address
	}
	l, err := mail.ParseAddressList(strings.ReplaceAll(out["to"], ";", ","))
	if err != nil || len(l) == 0 || len(l) > 20 {
		return nil, errors.New("fill in one or more email addresses to send to, with commas between them")
	}
	var to []string
	for _, a := range l {
		to = append(to, a.Address)
	}
	out["to"] = strings.Join(to, ", ")
	return out, nil
}

// tame takes the life out of what an attacker may have written.
func tame(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, s)
	return strings.NewReplacer("://", "[:]//", "www.", "www[.]", "@everyone", "@ everyone", "@here", "@ here").Replace(s)
}

// Text is the message in plain words.
func (m Message) Text() string {
	var b strings.Builder
	b.WriteString(tame(m.Head) + "\n")
	for _, l := range m.Lines {
		fmt.Fprintf(&b, "\n%s  %s on %s\n    %s\n", l.At.Format("15:04"), l.Sev, tame(l.Device), tame(l.Title))
	}
	if m.More > 0 {
		fmt.Fprintf(&b, "\nAnd %d more.\n", m.More)
	}
	if m.Foot != "" {
		b.WriteString("\n" + tame(m.Foot) + "\n")
	}
	return b.String()
}

// Client is for the links. It follows no redirects: a channel's link is the address itself.
var Client = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Send sends it, and gives an error in words for the page. Those never hold the link or the password.
func Send(ctx context.Context, kind string, f map[string]string, m Message) error {
	if kind == "email" {
		return email(ctx, f, m)
	}
	var body any
	switch kind {
	case "discord":
		t := []rune(m.Text())
		if len(t) > 1900 {
			t = append(t[:1900], []rune("...")...)
		}
		s := strings.ReplaceAll(string(t), "```", "'''")
		body = map[string]any{"content": "```\n" + s + "```", "username": "Elucetic", "allowed_mentions": map[string]any{"parse": []string{}}}
	case "slack":
		s := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "```", "'''").Replace(m.Text())
		body = map[string]any{"text": "```" + s + "```"}
	case "teams":
		blocks := []any{map[string]any{"type": "TextBlock", "text": plain(m.Head), "weight": "Bolder", "size": "Medium", "wrap": true}}
		for _, l := range m.Lines {
			blocks = append(blocks, map[string]any{"type": "TextBlock", "text": plain(fmt.Sprintf("%s  %s on %s: %s", l.At.Format("15:04"), l.Sev, l.Device, l.Title)), "wrap": true})
		}
		if m.More > 0 {
			blocks = append(blocks, map[string]any{"type": "TextBlock", "text": fmt.Sprintf("And %d more.", m.More)})
		}
		blocks = append(blocks, map[string]any{"type": "TextBlock", "text": plain(m.Foot), "wrap": true, "isSubtle": true, "size": "Small"})
		body = map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": blocks}}}}
	default:
		body = m
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", f["url"], bytes.NewReader(b))
	if err != nil {
		return errors.New("the link can't be used")
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := Client.Do(r)
	if err != nil {
		var u *url.Error // it holds the link, and the link is a key
		if errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("no connection: %w", err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	switch {
	case res.StatusCode/100 == 2:
		return nil
	case res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 404 || res.StatusCode == 410:
		return errors.New("the link doesn't work any more: make a new one there")
	case res.StatusCode == 429:
		return errors.New("it says there were too many messages")
	}
	return fmt.Errorf("it answered with %s", res.Status)
}

// plain keeps Teams from reading Markdown.
func plain(s string) string {
	return strings.NewReplacer("*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "#", "\\#", "`", "'").Replace(tame(s))
}

// roots is only for tests.
var tlsFor = func(host string) *tls.Config { return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12} }

func email(ctx context.Context, f map[string]string, m Message) error {
	addr := net.JoinHostPort(f["host"], f["port"])
	d := net.Dialer{Timeout: 15 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("no connection with the mail server: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(45 * time.Second))
	if f["port"] == "465" {
		c = tls.Client(c, tlsFor(f["host"]))
	}
	s, err := smtp.NewClient(c, f["host"])
	if err != nil {
		return fmt.Errorf("the mail server doesn't answer as one: %w", err)
	}
	defer s.Close()
	if f["port"] != "465" {
		if ok, _ := s.Extension("STARTTLS"); !ok {
			return errors.New("this mail server offers no encryption, so nothing was sent to it")
		}
		if err := s.StartTLS(tlsFor(f["host"])); err != nil {
			return fmt.Errorf("no encrypted connection with the mail server: %w", err)
		}
	}
	if f["user"] != "" {
		_, how := s.Extension("AUTH")
		var a smtp.Auth = smtp.PlainAuth("", f["user"], f["password"], f["host"])
		if !strings.Contains(how, "PLAIN") && strings.Contains(how, "LOGIN") {
			a = login{f["user"], f["password"]}
		}
		if err := s.Auth(a); err != nil {
			return errors.New("the mail server doesn't accept this name and password. Gmail and many others want an app password here, not your own")
		}
	}
	if err := s.Mail(f["from"]); err != nil {
		return fmt.Errorf("the mail server doesn't accept this sender: %w", err)
	}
	for _, to := range strings.Split(f["to"], ", ") {
		if err := s.Rcpt(to); err != nil {
			return fmt.Errorf("the mail server doesn't accept %s: %w", to, err)
		}
	}
	w, err := s.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(letter(f["from"], f["to"], m, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("the mail server refused the message: %w", err)
	}
	_ = s.Quit()
	return nil
}

func letter(from, to string, m Message, now time.Time) []byte {
	var b bytes.Buffer
	head := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	head("From", (&mail.Address{Name: "Elucetic", Address: from}).String())
	head("To", to)
	head("Subject", mime.QEncoding.Encode("utf-8", tame(m.Head)))
	head("Date", now.Format(time.RFC1123Z))
	head("Message-ID", fmt.Sprintf("<%d.elucetic@%s>", now.UnixNano(), from[strings.LastIndex(from, "@")+1:]))
	head("Auto-Submitted", "auto-generated")
	head("MIME-Version", "1.0")
	head("Content-Type", "text/plain; charset=utf-8")
	head("Content-Transfer-Encoding", "base64")
	b.WriteString("\r\n")
	t := base64.StdEncoding.EncodeToString([]byte(m.Text()))
	for len(t) > 76 {
		b.WriteString(t[:76] + "\r\n")
		t = t[76:]
	}
	b.WriteString(t + "\r\n")
	return b.Bytes()
}

// login is the older way to sign in, which some mail servers still want. Only used after encryption.
type login struct{ user, password string }

func (l login) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("not encrypted")
	}
	return "LOGIN", nil, nil
}

func (l login) Next(ask []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(string(ask)), "user") {
		return []byte(l.user), nil
	}
	return []byte(l.password), nil
}

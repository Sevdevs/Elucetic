// The Elucetic agent, for Linux and Windows. It reads the machine's logs, looks once an hour at its
// settings, ports and software, and every minute at what starts by itself and at the folders in folders.txt. It sends what it finds to Elucetic Watch over an encrypted connection.
// It has no way to receive or run commands. The one thing it takes from Watch is a list of
// addresses to block, and only where an administrator of this computer turned that on (guard.go).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"elucetic-watch/guard"
	"elucetic-watch/win"
)

type Config struct {
	Server string `json:"server"`
	Pin    string `json:"pin"`
	ID     string `json:"id"`
	Key    string `json:"key"`
}

type Line struct {
	T    time.Time         `json:"t"`
	Prog string            `json:"prog"`
	UID  string            `json:"uid,omitempty"`
	Msg  string            `json:"msg"`
	File string            `json:"file,omitempty"`
	XML  string            `json:"xml,omitempty"` // a Windows event, as Windows writes it
	Act  string            `json:"act,omitempty"` // what happened to File
	New  string            `json:"new,omitempty"`
	Old  string            `json:"old,omitempty"`
	N    int               `json:"n,omitempty"`
	Sum  string            `json:"sum,omitempty"`  // the first half of the SHA-256 of File
	Kind string            `json:"kind,omitempty"` // with F: which kind of log these parts are of
	F    map[string]string `json:"f,omitempty"`

	done func(*State) // Watch has this line: move the place in the log past it
}

type State struct {
	Cursor string               `json:"cursor,omitempty"`
	Files  map[string]string    `json:"files,omitempty"`
	Places map[string]win.Place `json:"places,omitempty"`
}

func (st *State) passed(ls []Line) {
	for _, l := range ls {
		if l.done != nil {
			l.done(st)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: elucetic-agent run|enrol [options]")
		os.Exit(2)
	}
	if done, err := guardCommand(os.Args[1], os.Args[2:]); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, "Elucetic:", err)
			os.Exit(1)
		}
		return
	}
	if done, err := whoCommand(os.Args[1], os.Args[2:]); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, "Elucetic:", err)
			os.Exit(1)
		}
		return
	}
	if os.Args[1] == "apply-update" && runtime.GOOS != "windows" {
		if err := applyUpdate(); err != nil {
			fmt.Fprintln(os.Stderr, "Elucetic:", err)
			os.Exit(1)
		}
		return
	}
	if own(os.Args[1], os.Args[2:]) { // what only this system has, such as installing itself
		return
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := fs.String("config", defaultConfig(), "where the agent keeps its settings")
	server := fs.String("server", "", "Watch's address, host:port")
	pin := fs.String("pin", "", "Watch's key (SHA-256, base64)")
	_ = fs.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "enrol":
		var code []byte
		if code, err = io.ReadAll(io.LimitReader(os.Stdin, 200)); err == nil { // not an argument: those show in the process list
			err = enrol(*path, *server, *pin, string(code))
		}
	case "run":
		err = run(context.Background(), *path)
	default:
		err = errors.New("unknown command " + os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Elucetic agent:", err)
		os.Exit(1)
	}
}

// client only talks to the Watch whose key matches the pin.
func client(pin string) *http.Client {
	return &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, IdleConnTimeout: 90 * time.Second, TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // replaced by the stricter check below: this exact key and no other
			VerifyConnection: func(s tls.ConnectionState) error {
				return checkPin(s.PeerCertificates, pin)
			}}}}
}

func checkPin(certs []*x509.Certificate, pin string) error {
	if len(certs) == 0 {
		return errors.New("no certificate")
	}
	s := sha256.Sum256(certs[0].RawSubjectPublicKeyInfo)
	if pin == "" || base64.StdEncoding.EncodeToString(s[:]) != pin {
		return errors.New("this is not the Elucetic Watch this agent was added to")
	}
	return nil
}

func post(ctx context.Context, c *http.Client, cfg Config, path string, in, out any) (int, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", "https://"+cfg.Server+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Device", cfg.ID)
	r.Header.Set("X-Key", cfg.Key)
	res, err := c.Do(r)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	if res.StatusCode != 200 {
		var e struct{ Error string }
		_ = json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return res.StatusCode, errors.New(e.Error)
	}
	if out != nil {
		return 200, json.Unmarshal(body, out)
	}
	return 200, nil
}

func enrol(path, server, pin, code string) error {
	host, _ := os.Hostname()
	cfg := Config{Server: server, Pin: pin}
	var got struct{ ID, Key string }
	if _, err := post(context.Background(), client(pin), cfg, "/v1/enrol", map[string]string{"code": strings.TrimSpace(code), "host": host}, &got); err != nil {
		return err
	}
	cfg.ID, cfg.Key = got.ID, got.Key
	return save(path, cfg)
}

func save(path string, v any) error {
	b, _ := json.Marshal(v)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// configPath is where the settings are; what is remembered goes beside them.
var configPath = defaultConfig()

// version is filled in when it is built.
var version = "dev"

// say is where problems go: the journal on Linux, a small file on Windows.
var say = func(a ...any) { fmt.Fprintln(os.Stderr, append([]any{"Elucetic agent:"}, a...)...) }

func run(ctx context.Context, path string) error {
	var cfg Config
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	configPath = path
	statePath := filepath.Join(filepath.Dir(path), "state.json")
	var st State
	if b, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	// The channel is small on purpose. When Watch is off, reading stops and the
	// system's own log keeps the lines until Watch is back.
	lines := make(chan Line, 2000)
	var src source
	go src.follow(st, lines)
	go folders(filepath.Dir(path), lines)
	go logFiles(filepath.Dir(path), lines)

	c := client(cfg.Pin)
	var up updater
	_ = os.RemoveAll(filepath.Join(filepath.Dir(path), "update"))
	var batch []Line
	var health map[string]any
	var filesAt, healthAt, factsAt, asked time.Time
	var facts any
	size, passed := 0, ""
	wait := 3 * time.Second
	for {
		timer := time.After(wait)
	fill:
		for {
			in := lines
			if len(batch) >= 1000 || size > 4<<20 {
				in = nil // enough for one time
			}
			select {
			case l := <-in:
				batch, size = append(batch, l), size+len(l.Msg)*(1+min(1, len(l.F)))+len(l.XML)
			case <-timer:
				break fill
			case <-ctx.Done():
				return nil
			}
		}
		if time.Since(filesAt) > time.Minute {
			filesAt = time.Now()
			now, news := systemFiles(st.Files)
			batch, st.Files = append(batch, news...), now
		}
		if time.Since(healthAt) > 20*time.Second {
			healthAt, health = time.Now(), readHealth()
		}
		if time.Since(factsAt) > time.Hour {
			factsAt, facts = time.Now(), lookInside()
		}
		b := blocking()
		if health == nil && facts == nil && len(batch) == 0 && (b == nil || time.Since(asked) < 5*time.Second) { // where blocking is on, the list may not wait
			continue
		}
		asked = time.Now()
		state := src.state()
		if b != nil {
			state = append(state, b)
		}
		if n, _ := folderNote.Load().(string); n != "" {
			state = append(state, map[string]any{"name": "Folders", "ok": false, "note": n})
		}
		var answer struct {
			Block   []guard.Entry `json:"block"`
			Folders *[]string     `json:"folders"`
			Update  string        `json:"update"` // the version somebody wants here
		}
		code, err := post(ctx, c, cfg, "/v1/report", map[string]any{"health": health, "sources": state, "lines": batch, "facts": facts, "agent": aboutMe()}, &answer)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			say("could not send:", err)
			wait = min(wait*2, time.Minute)
			if code == http.StatusBadRequest || code == http.StatusRequestEntityTooLarge {
				// Watch will never take this one; keeping it would block everything after it.
				st.passed(batch)
				batch, size, facts = nil, 0, nil
			}
			if code == http.StatusForbidden { // removed from Watch, or being told to slow down
				wait = 5 * time.Minute
			}
			continue
		}
		wait, health, facts = 3*time.Second, nil, nil
		passOn(filepath.Dir(path), answer.Block, &passed)
		if answer.Folders != nil {
			takeFolders(filepath.Dir(path), *answer.Folders)
		}
		st.passed(batch)
		batch, size = nil, 0
		if err := save(statePath, st); err != nil {
			say(err)
		}
		if answer.Update != "" {
			up.offered(ctx, c, cfg, answer.Update)
		}
	}
}

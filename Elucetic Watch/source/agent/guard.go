package main

// The guard: blocks addresses that Watch names, if an administrator of this computer
// turned that on with "elucetic-agent guard-on". It runs apart from the agent, because it
// needs rights the agent doesn't have. The agent only passes the list on.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"elucetic-watch/guard"
)

type guardConfig struct {
	List  string   `json:"list"`
	Never []string `json:"never"`
}

func guardCommand(cmd string, args []string) (done bool, err error) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := guardHome()
	conf := filepath.Join(dir, "guard.json")
	switch cmd {
	case "guard-on":
		list := fs.String("list", filepath.Join(filepath.Dir(defaultConfig()), "blocks.json"), "the list Watch or the agent writes")
		never := fs.String("never", "", "addresses or networks to leave alone, with commas between them")
		_ = fs.Parse(args)
		if !admin() {
			return true, errors.New("this needs an administrator")
		}
		c := guardConfig{List: *list, Never: []string{}}
		for _, s := range strings.Split(*never, ",") {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			_, e1 := netip.ParseAddr(s)
			_, e2 := netip.ParsePrefix(s)
			if e1 != nil && e2 != nil {
				return true, fmt.Errorf("%s is no address or network", s)
			}
			c.Never = append(c.Never, s)
		}
		var a Config // Watch itself is never blocked
		if b, err := os.ReadFile(defaultConfig()); err == nil && json.Unmarshal(b, &a) == nil {
			if h, _, err := net.SplitHostPort(a.Server); err == nil {
				c.Never = append(c.Never, h)
			}
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return true, err
		}
		b, _ := json.MarshalIndent(c, "", " ")
		if err := os.WriteFile(conf, b, 0o644); err != nil {
			return true, err
		}
		if err := guardInstall(); err != nil {
			return true, err
		}
		fmt.Println("Elucetic: this computer now blocks the addresses that Watch names, each for a limited time. Undo it with guard-off.")
		return true, nil
	case "guard-off":
		if !admin() {
			return true, errors.New("this needs an administrator")
		}
		guardRemove()
		_ = guard.Put(nil, time.Now())
		_ = os.Remove(conf)
		_ = os.Remove(filepath.Join(dir, "state.json"))
		_ = os.Remove(filepath.Join(dir, "last.json"))
		fmt.Println("Elucetic: nothing is blocked any more, and nothing will be.")
		return true, nil
	case "guard-clear": // when the service stops
		return true, guard.Put(nil, time.Now())
	case "guard":
		loop := fs.Bool("loop", false, "keep running")
		_ = fs.Parse(args)
		return true, guardRun(context.Background(), dir, *loop, guard.Put)
	}
	return false, nil
}

func guardRun(ctx context.Context, dir string, loop bool, put guard.Firewall) error {
	var wrote guard.State
	for {
		var c guardConfig
		b, err := os.ReadFile(filepath.Join(dir, "guard.json"))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &c); err != nil {
			return err
		}
		l, _ := os.ReadFile(filepath.Join(dir, "last.json"))
		last, was := string(l), string(l)
		if loop && firstGuard {
			last, firstGuard = "", false // after a restart of the computer the firewall is empty
		}
		st, err := guard.Step(c.List, c.Never, &last, put, time.Now())
		if err != nil && st.Error == "" {
			st = guard.State{At: time.Now(), Error: err.Error(), IPs: []string{}}
		}
		if last != was {
			_ = os.WriteFile(filepath.Join(dir, "last.json"), []byte(last), 0o644)
		}
		if st.Error != wrote.Error || !slices.Equal(st.IPs, wrote.IPs) || st.At.Sub(wrote.At) > 30*time.Second { // not every time: it wears a disk
			b, _ = json.Marshal(st)
			tmp := filepath.Join(dir, "state.tmp")
			if err := os.WriteFile(tmp, b, 0o644); err == nil && os.Rename(tmp, filepath.Join(dir, "state.json")) == nil {
				wrote = st
			}
		}
		if !loop {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

var firstGuard = true

// blocking tells Watch whether this computer blocks, as one of its sources. nil when it was never turned on.
func blocking() map[string]any {
	b, err := os.ReadFile(filepath.Join(guardHome(), "state.json"))
	if err != nil {
		return nil
	}
	var st guard.State
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	out := map[string]any{"name": "Blocking", "ok": true, "note": ""}
	switch {
	case st.Error != "":
		out["ok"], out["note"] = false, st.Error
	case time.Since(st.At) > 5*time.Minute:
		out["ok"], out["note"] = false, "The guard on that computer isn't running"
	case st.Count > 0:
		out["note"] = fmt.Sprintf("%d blocked now", st.Count)
	}
	return out
}

// passOn writes Watch's list where the guard reads it.
func passOn(dir string, l []guard.Entry, was *string) {
	if _, err := os.Stat(filepath.Join(guardHome(), "guard.json")); err != nil {
		return // nobody turned it on here
	}
	l = slices.DeleteFunc(l, func(e guard.Entry) bool { _, err := guard.Address(e.IP); return err != nil })
	b, _ := json.Marshal(l)
	if string(b) == *was {
		return
	}
	if err := save(filepath.Join(dir, "blocks.json"), l); err != nil {
		say("blocking:", err)
		return
	}
	*was = string(b)
}

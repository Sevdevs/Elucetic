package main

// Updates. The agent asks Watch for a newer version only when Watch says somebody wants
// it, checks it, and puts it ready in its own folder. It can't install it: that is done by
// a part with the rights for it ("apply-update"), which believes nothing the agent or Watch
// says. It copies the update to where only administrators can write, checks the signature
// of the release key again, takes only a newer version, and puts the old one back when the
// new one doesn't get through to Watch.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"elucetic-watch/update"
)

const (
	arch      = runtime.GOOS + "-" + runtime.GOARCH
	mostAgent = 64 << 20
)

// updateResult is what came of the last update, for Watch.
type updateResult struct {
	Version string    `json:"version"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

func readResult(dir string) *updateResult {
	var r updateResult
	if b, err := os.ReadFile(filepath.Join(dir, "update.json")); err != nil || json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}

// aboutMe is what Watch has to know to offer an update.
func aboutMe() map[string]any {
	m := map[string]any{"version": version, "arch": arch, "can": canUpdate()}
	if r := readResult(programDir()); r != nil {
		m["result"] = r
	}
	return m
}

func programDir() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(self)
}

// updater fetches what Watch offers. The same version is tried once in ten minutes.
type updater struct {
	tried string
	at    time.Time
}

func (u *updater) offered(ctx context.Context, c *http.Client, cfg Config, v string) {
	if !update.Newer(v, version) || !canUpdate() || u.tried == v && time.Since(u.at) < 10*time.Minute {
		return
	}
	u.tried, u.at = v, time.Now()
	if err := fetchUpdate(ctx, c, cfg, filepath.Join(filepath.Dir(configPath), "update")); err != nil {
		say("update:", err)
		return
	}
	if err := startUpdate(); err != nil {
		say("update:", err)
	}
}

func fetchUpdate(ctx context.Context, c *http.Client, cfg Config, dir string) error {
	var l struct{ List, Sig string }
	if _, err := post(ctx, c, cfg, "/v1/update", map[string]string{"arch": arch}, &l); err != nil {
		return err
	}
	s, err := update.Open([]byte(l.List), []byte(l.Sig))
	if err != nil {
		return err
	}
	if !update.Newer(s.Version, version) {
		return errors.New("Watch offers an older version")
	}
	r, err := http.NewRequestWithContext(ctx, "GET", "https://"+cfg.Server+"/v1/update/"+arch, nil)
	if err != nil {
		return err
	}
	r.Header.Set("X-Device", cfg.ID)
	r.Header.Set("X-Key", cfg.Key)
	slow := *c
	slow.Timeout = 10 * time.Minute
	res, err := slow.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New(res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, mostAgent))
	if err != nil {
		return err
	}
	if err := s.Check(arch, b); err != nil {
		return err
	}
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		b    []byte
	}{{"agent", b}, {update.ListFile, []byte(l.List)}, {update.ListFile + ".sig", []byte(l.Sig)}, {"ready", []byte(s.Version)}} { // ready comes last: Linux starts on it
		if err := os.WriteFile(filepath.Join(dir, f.name), f.b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ---- the part with the rights ------------------------------------------------------

// swap is what applying an update needs from the system.
type swap struct {
	from        string // where the agent put it; the agent can write there, so nothing in it is believed
	exe, state  string
	stop, start func() error
	patience    time.Duration
	after       func(version string)
}

func plainFile(p string, most int64) ([]byte, error) {
	if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("there is no update ready")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, most))
}

func (s swap) apply() (res updateResult) {
	fail := func(err error) updateResult {
		res.OK, res.Error, res.At = false, err.Error(), time.Now()
		return res
	}
	list, err := plainFile(filepath.Join(s.from, update.ListFile), 64<<10)
	if err != nil {
		return fail(err)
	}
	sig, err := plainFile(filepath.Join(s.from, update.ListFile+".sig"), 1<<10)
	if err != nil {
		return fail(err)
	}
	b, err := plainFile(filepath.Join(s.from, "agent"), mostAgent)
	if err != nil {
		return fail(err)
	}
	// From here on only what is in memory counts.
	l, err := update.Open(list, sig)
	if err != nil {
		return fail(err)
	}
	res.Version = l.Version
	if !update.Newer(l.Version, version) {
		return fail(fmt.Errorf("%s isn't newer than %s", l.Version, version))
	}
	if err := l.Check(arch, b); err != nil {
		return fail(err)
	}
	next, old := s.exe+".next", s.exe+".old"
	_ = os.Remove(next)
	_ = os.Remove(old)
	if err := os.WriteFile(next, b, 0o755); err != nil {
		_ = os.Remove(next)
		return fail(err)
	}
	if err := s.stop(); err != nil {
		_ = os.Remove(next)
		_ = s.start()
		return fail(err)
	}
	if err := os.Rename(s.exe, old); err != nil { // a program that runs can be renamed, also on Windows
		_ = os.Remove(next)
		_ = s.start()
		return fail(err)
	}
	back := func(why error) updateResult {
		_ = s.stop()
		_ = os.Remove(s.exe)
		if err := os.Rename(old, s.exe); err != nil {
			why = fmt.Errorf("%w; and the old version could not be put back: %v", why, err)
		}
		_ = s.start()
		return fail(why)
	}
	if err := os.Rename(next, s.exe); err != nil {
		return back(err)
	}
	began := time.Now()
	if err := s.start(); err != nil {
		return back(fmt.Errorf("the new version didn't start: %w", err))
	}
	for time.Since(began) < s.patience { // the agent writes this file after Watch took a report
		if st, err := os.Stat(s.state); err == nil && st.ModTime().After(began) {
			_ = os.Remove(old) // Windows keeps it while this very program runs from it; the next update takes it away
			if s.after != nil {
				s.after(l.Version)
			}
			res.OK, res.At = true, time.Now()
			return res
		}
		time.Sleep(500 * time.Millisecond)
	}
	return back(errors.New("the new version didn't get through to Watch, so the old one was put back"))
}

func applyUpdate() error {
	if !admin() {
		return errors.New("this needs an administrator")
	}
	s, err := thisSwap()
	if err != nil {
		return err
	}
	if !exists(filepath.Join(s.from, "ready")) { // systemd also starts this when the file goes away
		return nil
	}
	r := s.apply()
	b, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.exe), "update.json"), b, 0o644); err != nil {
		return err
	}
	if !r.OK {
		return errors.New(r.Error)
	}
	return nil
}

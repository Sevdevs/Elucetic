package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestGuardNext(t *testing.T) {
	now := time.Now()
	soon, none := now.Add(time.Minute), time.Time{}
	for _, c := range []struct {
		what                  string
		on, stopped, up, same bool
		misses                int
		room                  time.Time
		want                  string
	}{
		{"turned off", false, false, true, true, 0, none, guardEnd},
		{"somebody chose Stop", true, true, false, false, 99, none, guardEnd},
		{"it runs", true, false, true, true, 0, none, guardWait},
		{"after an update", true, false, true, false, 0, none, guardEnd},
		{"just gone, perhaps an update", true, false, false, false, 1, none, guardWait},
		{"really gone", true, false, false, false, missesBefore, none, guardStart},
		{"somebody is opening it", true, false, false, false, 20, soon, guardWait},
		{"they didn't after all", true, false, false, false, 20, now.Add(-time.Second), guardStart},
	} {
		if got := guardNext(c.on, c.stopped, c.up, c.same, c.misses, now, c.room); got != c.want {
			t.Errorf("%s: %s, not %s", c.what, got, c.want)
		}
	}
}

func TestStoppedUntilARestart(t *testing.T) {
	b := inBackground(t.TempDir())
	if b.On() || b.Stopped(time.Time{}) {
		t.Error("on or stopped before anything was said")
	}
	if err := b.set(true); err != nil || !b.On() {
		t.Fatal(err)
	}
	b.mark("stopped")
	if !b.Stopped(time.Now().Add(-time.Hour)) || b.Stopped(time.Now().Add(time.Hour)) {
		t.Error("Stop should last until the PC restarts, and no longer")
	}
	b.unmark("stopped")
	if b.Stopped(time.Now().Add(-time.Hour)) || b.set(false) != nil || b.On() || b.set(false) != nil {
		t.Error("opening it or turning it off")
	}
}

func TestSetBackground(t *testing.T) {
	ag := NewAgent(App{ID: "home", dir: t.TempDir()}, nil, Ops{})
	if ag.setBackground(true, 0) == nil {
		t.Error("not on Windows")
	}
	b := ag.background()
	ag.ops.BackgroundTask = func(bool) error { return errors.New("you chose No") }
	if ag.setBackground(true, 0) == nil || b.On() {
		t.Error("on although Windows said no")
	}
	ag.ops.BackgroundTask = func(bool) error { return nil }
	if ag.setBackground(true, time.Millisecond) == nil || b.On() {
		t.Error("on although the task never ran")
	}
	ag.ops.BackgroundTask = func(bool) error {
		if !b.On() {
			t.Error("the guard would end at once")
		}
		b.mark("seen")
		return nil
	}
	if err := ag.setBackground(true, time.Second); err != nil || !b.On() {
		t.Error(err)
	}
	ag.ops.BackgroundTask = func(bool) error { return errors.New("no") }
	if ag.setBackground(false, 0) == nil || !b.On() {
		t.Error("the task is still there, so it is still on")
	}
	ag.ops.BackgroundTask = func(bool) error { return nil }
	if ag.setBackground(false, 0) != nil || b.On() {
		t.Error("off")
	}
}

func TestTaskScript(t *testing.T) {
	on := taskScript(`F:\Heinz's stuff\Elucetic.exe`, `F:\Heinz's stuff`, `PC\o'neil`, true)
	for _, want := range []string{`'F:\Heinz''s stuff\Elucetic.exe'`, `'PC\o''neil'`, "S4U", "-RunLevel Limited", "-AllowStartIfOnBatteries", "[TimeSpan]::Zero"} {
		if !strings.Contains(on, want) {
			t.Error("without", want)
		}
	}
	if strings.Contains(on, `"`) || strings.Contains(strings.ToLower(on), "password") {
		t.Error(on)
	}
	pw := os.Getenv("PWSH")
	if pw == "" {
		return
	}
	for _, s := range []string{on, taskScript("a", "b", "c", false)} {
		c := exec.Command(pw, "-NoProfile", "-Command", "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:S,[ref]$null,[ref]$e); $e.Count")
		c.Env = append(os.Environ(), "S="+s)
		if out, err := c.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
			t.Error(string(out), err)
		}
	}
}

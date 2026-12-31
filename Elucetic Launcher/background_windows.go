//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const needsDesktop = "starts when somebody opens Elucetic on this PC"

var (
	sessionOf = kernel32.NewProc("ProcessIdToSessionId")
	tickCount = kernel32.NewProc("GetTickCount64")
)

// unattended: this program runs in session 0, where Windows keeps what has no desktop.
var unattended = sync.OnceValue(func() bool {
	var id uint32
	r, _, _ := sessionOf.Call(uintptr(os.Getpid()), uintptr(unsafe.Pointer(&id)))
	return r != 0 && id == 0
})

func bootTime() time.Time {
	ms, _, _ := tickCount.Call()
	return time.Now().Add(-time.Duration(ms) * time.Millisecond)
}

// setBackgroundTask makes or removes the task, after Windows' own administrator question.
func setBackgroundTask(on bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	me, err := user.Current()
	if err != nil {
		return err
	}
	if strings.ContainsAny(exe+me.Username, `"`) {
		return errors.New("Elucetic's folder has an odd name")
	}
	c := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference = 'Stop'; $p = Start-Process (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-Command','"+
			strings.ReplaceAll(strings.ReplaceAll(taskScript(exe, filepath.Dir(exe), me.Username, on), `"`, `\"`), "'", "''")+"'; exit $p.ExitCode")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	if out, err := c.CombinedOutput(); err != nil {
		if strings.TrimSpace(string(out)) != "" {
			return errors.New("Windows didn't allow it, or you chose No")
		}
		return errors.New("Windows' Task Scheduler didn't take it")
	}
	return nil
}

// guard is what Windows runs ("Elucetic.exe -background").
func guard(root string, home App) {
	b := inBackground(filepath.Join(root, "Elucetic Home"))
	if !b.On() {
		return
	}
	var logw io.Writer = io.Discard
	if f, err := os.OpenFile(agentLogPath(root), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		defer f.Close()
		logw = f
	}
	say := func(f string, a ...any) {
		fmt.Fprintf(logw, "%s  background: %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(f, a...))
	}
	b.mark("seen")
	misses := 0
	var roomUntil time.Time
	for ; ; time.Sleep(3 * time.Second) {
		v, up := alive(home)
		if up {
			misses, roomUntil = 0, time.Time{}
		} else {
			misses++
		}
		switch guardNext(b.On(), b.Stopped(bootTime()), up, v == home.Version, misses, time.Now(), roomUntil) {
		case guardEnd:
			return
		case guardStart:
			b.unmark("stopped")
			b.unmark("room")
			say("nobody runs Elucetic, so it starts here")
			self, _ := os.Executable()
			cmd := exec.Command(self, "-agent")
			cmd.Dir = root
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | createNewProcessGroup}
			if err := cmd.Run(); err != nil {
				say("the control centre ended: %v", err)
				time.Sleep(30 * time.Second)
			}
			misses = 0
			if !b.marked("room").IsZero() {
				b.unmark("room")
				roomUntil = time.Now().Add(2 * time.Minute)
			}
		}
	}
}

// giveRoom is the other side of makeRoom: somebody opened Elucetic, so the one in the
// background stops its apps and ends. An update or a start under way goes first.
func (ag *Agent) giveRoom() {
	b := ag.background()
	for range time.Tick(500 * time.Millisecond) {
		if b.marked("room").IsZero() || ag.updating() || ag.Phase() == "starting" {
			continue
		}
		ag.Log("info", "Somebody opened Elucetic on this PC: the one in the background makes room")
		ag.Stop()
		return
	}
}

// wakeGuard: the guard ends after Stop. If this is refused, Windows starts it within minutes.
func wakeGuard(home App) {
	if !inBackground(home.dir).On() {
		return
	}
	c := exec.Command("schtasks", "/run", "/tn", backgroundTask)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = c.Run()
}

// makeRoom is the first thing opening Elucetic does: the control centre in the background
// steps aside, because it can't start Docker, use the clipboard or ask Windows for anything.
func makeRoom(root string, home App) {
	b := inBackground(home.dir)
	if !b.On() {
		return
	}
	b.unmark("stopped")
	if !aloneNow() {
		return
	}
	step("Taking over from the background")
	b.mark("room")
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if _, up := alive(home); !up {
			return
		}
	}
	b.unmark("room")
}

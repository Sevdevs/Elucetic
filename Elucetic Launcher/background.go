package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Elucetic without anybody signed in to Windows. A Windows task starts "Elucetic.exe
// -background" with the PC. That is only a guard: while no control centre runs, it starts
// one itself, with Watch and Respond. Everything else needs a person's desktop (Docker,
// the clipboard, questions from Windows). When somebody opens Elucetic, the one in the
// background makes room; when they sign out of Windows, the guard starts it again.

const (
	backgroundTask = "Elucetic in the background"
	backgroundHome = "background" // in Elucetic Home
	missesBefore   = 5            // looks without an answer before the guard starts one: an update takes a few seconds
)

var unattendedApps = map[string]bool{"watch": true, "respond": true}

type backgroundFiles struct{ dir string }

func inBackground(home string) backgroundFiles {
	return backgroundFiles{filepath.Join(home, backgroundHome)}
}
func (b backgroundFiles) path(n string) string { return filepath.Join(b.dir, n) }

func (b backgroundFiles) On() bool {
	var s struct {
		On bool `json:"on"`
	}
	raw, err := os.ReadFile(b.path("state.json"))
	return err == nil && json.Unmarshal(raw, &s) == nil && s.On
}

func (b backgroundFiles) set(on bool) error {
	if !on {
		if err := os.Remove(b.path("state.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(b.path("state.json"), []byte(`{"on": true}`+"\n"), 0o600)
}

// mark and marked: small files with only a time.
func (b backgroundFiles) mark(n string) {
	_ = os.WriteFile(b.path(n), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600)
}

func (b backgroundFiles) marked(n string) time.Time {
	raw, err := os.ReadFile(b.path(n))
	if err != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	return t
}

func (b backgroundFiles) unmark(n string) { _ = os.Remove(b.path(n)) }

// Stopped: somebody chose Stop, and hasn't opened Elucetic or restarted the PC since.
func (b backgroundFiles) Stopped(boot time.Time) bool {
	t := b.marked("stopped")
	return !t.IsZero() && !t.Before(boot)
}

// aloneNow: the control centre that runs is one without a desktop.
func aloneNow() bool {
	c := http.Client{Timeout: 2 * time.Second}
	r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz.json", homePort))
	if err != nil {
		return false
	}
	defer r.Body.Close()
	var h struct {
		Alone bool `json:"alone"`
	}
	return json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&h) == nil && h.Alone
}

// What the guard does next.
const (
	guardWait  = "wait"
	guardStart = "start"
	guardEnd   = "end"
)

// guardNext decides, from one look at this PC. misses counts the looks in a row without a
// control centre; roomUntil is until when somebody who is opening Elucetic gets the time for it.
func guardNext(on, stopped, up, sameVersion bool, misses int, now, roomUntil time.Time) string {
	switch {
	case !on || stopped:
		return guardEnd
	case up && !sameVersion:
		return guardEnd // after an update: Windows starts the new guard within minutes
	case up || now.Before(roomUntil):
		return guardWait
	case misses >= missesBefore:
		return guardStart
	}
	return guardWait
}

// taskScript has Windows start the guard with the PC, as this user, without a password
// being kept and without administrator rights. The second trigger is for when it ended.
func taskScript(exe, dir, user string, on bool) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	if !on {
		return "$ErrorActionPreference = 'Stop'; if (Get-ScheduledTask -TaskName " + q(backgroundTask) + " -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName " + q(backgroundTask) + " -Confirm:$false }"
	}
	return "$ErrorActionPreference = 'Stop'; " +
		"$a = New-ScheduledTaskAction -Execute " + q(exe) + " -Argument '-background' -WorkingDirectory " + q(dir) + "; " +
		"$t = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 5))); " +
		"$p = New-ScheduledTaskPrincipal -UserId " + q(user) + " -LogonType S4U -RunLevel Limited; " +
		"$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable -Priority 5; " +
		"Register-ScheduledTask -TaskName " + q(backgroundTask) + " -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; " +
		"Start-ScheduledTask -TaskName " + q(backgroundTask)
}

func (ag *Agent) background() backgroundFiles { return inBackground(ag.Home.dir) }

// setBackground turns it on or off. on is only true once the guard has shown it runs.
func (ag *Agent) setBackground(on bool, patience time.Duration) error {
	if ag.ops.BackgroundTask == nil {
		return errors.New("this only works on Windows")
	}
	b, was := ag.background(), time.Now().Add(-time.Second)
	if on == b.On() {
		return nil
	}
	if on {
		b.unmark("stopped")
		b.unmark("seen")
		if err := b.set(true); err != nil { // first: the guard ends at once without it
			return err
		}
	}
	if err := ag.ops.BackgroundTask(on); err != nil {
		if on {
			_ = b.set(false)
		}
		return err
	}
	if !on {
		return b.set(false)
	}
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if b.marked("seen").After(was.Truncate(time.Second).Add(-time.Second)) {
			ag.Log("ok", "Elucetic now also runs when nobody is signed in to Windows")
			return nil
		}
	}
	_ = b.set(false)
	return errors.New("Windows has the task but didn't start it. Your Windows account may not be allowed to run tasks while signed out. Nothing was turned on")
}

func (ag *Agent) backgroundRoutes(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/background", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "can": ag.ops.BackgroundTask != nil, "on": ag.background().On(), "alone": ag.Unattended})
	})
	api("/api/background/set", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			On bool `json:"on"`
		}
		if !readJSON(w, r, &q) {
			return
		}
		if err := ag.setBackground(q.On, 20*time.Second); err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
}

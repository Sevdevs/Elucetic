//go:build windows

package main

// Reads this PC's own event logs. The Security log is only for administrators and
// the "Event Log Readers" group, which Watch can ask Windows to add this user to.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"elucetic-watch/files"
	"elucetic-watch/guard"
	"elucetic-watch/win"
)

// watchLocal reads this PC's logs every few seconds, from where it stopped last time.
func watchLocal(h *Hub, dir string) {
	path := filepath.Join(dir, "places.json")
	places := map[string]win.Place{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &places)
	}
	for {
		src := make([]Source, 0, len(win.Channels))
		moved := false
		var all []Event
		for _, c := range win.Channels {
			s := Source{Name: c.Label, OK: true}
			for i := 0; i < 20; i++ { // catch up, but let the other logs have a turn
				raw, more, err := win.Read(c.Name, c.Pick, places[c.Key])
				for _, r := range raw {
					if e, _, ok := parseWindows(r.XML); ok {
						all = append(all, e)
					}
				}
				if len(raw) > 0 {
					places[c.Key], moved = raw[len(raw)-1].After, true
				}
				if err != nil {
					s.OK, s.Note = false, explain(c.Name, err)
				}
				if err != nil || !more {
					break
				}
			}
			if c.Label != "" {
				src = append(src, s)
			}
		}
		if moved {
			// Together and in order: a rule may need a line from another log first.
			sort.SliceStable(all, func(i, j int) bool { return all[i].T.Before(all[j].T) })
			h.Ingest(localID, all)
			h.Save() // the events first: reading one twice is better than losing it
			_ = writeFile(path, places)
		}
		h.Report(localID, "", health(), src)
		time.Sleep(5 * time.Second)
	}
}

// recordPrograms does what files.RecordScript says, after Windows' own administrator question.
func recordPrograms(on bool) error { return asAdmin(files.RecordScript(on)) }

// recordsTasks: Watch before 0.18.1 had Windows record programs, but not new tasks.
func recordsTasks() bool { return win.Text(files.RecordKey, "SecurityLog") != "" }

// seal encrypts something for this Windows user on this PC, and unseal opens it.
func seal(b []byte) ([]byte, error) {
	if !sealsItself() {
		return win.Protect(b)
	}
	key, err := sealKey(true)
	if err != nil {
		return nil, err
	}
	return ownSeal(key, b)
}

func unseal(b []byte) ([]byte, error) {
	if !ownSealed(b) {
		return win.Unprotect(b)
	}
	key, err := sealKey(false)
	if err != nil {
		return nil, err
	}
	return ownUnseal(key, b)
}

func sealsItself() bool {
	exe, err := os.Executable()
	return err == nil && backgroundOn(filepath.Join(filepath.Dir(exe), "..", "Elucetic Home"))
}

// sealKey is kept in the user's own folder, where other people on this PC can't read, and
// locked to this PC.
func sealKey(fresh bool) ([]byte, error) {
	dir := os.Getenv("LOCALAPPDATA")
	if dir == "" {
		return nil, errors.New("Windows didn't say where this user's own folder is")
	}
	p := filepath.Join(dir, "Elucetic", "seal.key")
	b, err := os.ReadFile(p)
	if err == nil {
		return win.Unprotect(b)
	}
	if !fresh || !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if b, err = win.ProtectPC(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	return key, os.WriteFile(p, b, 0o600)
}

// recordWho has Windows write down who changes something in these folders.
func recordWho(roots []string, on bool) error { return asAdmin(files.WhoScript(roots, on)) }

func guardFolder() string {
	p := win.Text(`SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramFilesDir")
	if p == "" {
		p = `C:\Program Files`
	}
	return filepath.Join(p, "Elucetic Guard")
}

// localGuard installs the guard on this PC, or takes it away. The program is copied to a
// folder where only administrators can write, and started only if it is exactly the one
// that came with Watch: it runs with full rights, and Watch's own folder is open to
// everything this user runs.
func localGuard(dir string, on bool) error {
	to := guardFolder()
	exe := filepath.Join(to, "elucetic-guard.exe")
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	if strings.ContainsAny(dir+to, "\"\r\n") {
		return errors.New("Watch is in a folder with an odd name")
	}
	if !on {
		return asAdmin("if (Test-Path " + q(exe) + ") { & " + q(exe) + " guard-off; if ($LASTEXITCODE) { exit 3 } }; Remove-Item " + q(to) + " -Recurse -Force -ErrorAction SilentlyContinue; exit 0")
	}
	b, err := agentBinary("windows-amd64")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "elucetic-guard-*.exe")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Close()
	}
	if err != nil {
		return err
	}
	list, err := filepath.Abs(filepath.Join(dir, "blocks.json"))
	if err != nil {
		return err
	}
	return asAdmin("$ErrorActionPreference = 'Stop'; try { New-Item -ItemType Directory -Force " + q(to) + " | Out-Null; if (Test-Path " + q(exe) + ") { Stop-ScheduledTask -TaskName 'Elucetic Guard' -ErrorAction SilentlyContinue; Start-Sleep 2 }; Copy-Item " + q(f.Name()) + " " + q(exe) + " -Force; " +
		"if ((Get-FileHash " + q(exe) + ").Hash -ne " + q(fmt.Sprintf("%X", sha256.Sum256(b))) + ") { Remove-Item " + q(exe) + "; exit 3 }; " +
		"& " + q(exe) + " guard-on -list " + q(list) + "; if ($LASTEXITCODE) { exit 3 }; exit 0 } catch { exit 3 }")
}

func localGuardState() map[string]any {
	b, err := os.ReadFile(filepath.Join(guardFolder(), "state.json"))
	if err != nil {
		if _, err := os.Stat(filepath.Join(guardFolder(), "guard.json")); err == nil {
			return map[string]any{"on": true, "error": "It was turned on, but it hasn't run yet"}
		}
		return map[string]any{"on": false}
	}
	var st guard.State
	if json.Unmarshal(b, &st) != nil {
		return map[string]any{"on": true, "error": "What it wrote can't be read"}
	}
	out := map[string]any{"on": true, "count": st.Count, "ips": st.IPs, "error": st.Error}
	if st.Error == "" && time.Since(st.At) > 5*time.Minute {
		out["error"] = "It stopped running"
	}
	return out
}

func explain(name string, err error) string {
	switch {
	case errors.Is(err, win.ErrAccessDenied):
		if name == "Security" {
			return needAccess
		}
		return "Windows doesn't let this user read it"
	case errors.Is(err, win.ErrNoChannel):
		return "This PC doesn't have this log"
	}
	return fmt.Sprintf("Windows says: %v", err)
}

func health() *Health { h := Health(*win.Look()); return &h }

var reSID = regexp.MustCompile(`^S-1-[0-9-]+$`)

// allowSecurityLog asks Windows, with its own administrator question, to add
// this user to the Event Log Readers group. That gives read access to the logs
// and nothing else.
func allowSecurityLog() error {
	u, err := user.Current()
	if err != nil {
		return err
	}
	if !reSID.MatchString(u.Uid) {
		return errors.New("Windows didn't say who this user is")
	}
	inner := "Add-LocalGroupMember -SID S-1-5-32-573 -Member " + u.Uid + " -ErrorAction SilentlyContinue; " +
		"if (Get-LocalGroupMember -SID S-1-5-32-573 | Where-Object { $_.SID.Value -eq '" + u.Uid + "' }) { exit 0 } else { exit 3 }"
	return asAdmin(inner)
}

// asAdmin runs a PowerShell command after Windows' own administrator question.
func asAdmin(inner string) error {
	script := "$ErrorActionPreference = 'Stop'; $p = Start-Process (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-Command','" +
		strings.ReplaceAll(inner, "'", "''") + "'; exit $p.ExitCode"
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.TrimSpace(string(out)) != "" {
			return errors.New("Windows did not allow it, or you chose No")
		}
		return fmt.Errorf("it didn't work (%v)", err)
	}
	return nil
}

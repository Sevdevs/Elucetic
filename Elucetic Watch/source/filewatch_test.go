package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"elucetic-watch/files"
)

func TestWhatStartsByItself(t *testing.T) {
	const run, once, nt = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\X`, `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\X`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\`
	for _, c := range []struct {
		path, act, now, msg string
		sev                 int
	}{
		{run, files.Added, `"C:\Program Files\X\x.exe" --tray`, "", sevMedium},
		{run, files.Added, `C:\Users\a\AppData\Local\Discord\Update.exe --processStart Discord.exe`, "", sevMedium},
		{run, files.Added, `powershell -w hidden -enc AAAA`, "", sevHigh},
		{run, files.Changed, `C:\Users\Public\x.exe`, "", sevHigh},
		{run, "updated", `C:\X\2.0\x.exe`, "", 0},
		{run, files.Deleted, "", "", 0},
		{once, files.Added, `C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\a\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"`, "", 0},
		{once, files.Added, `C:\Windows\system32\cmd.exe /q /c del /q x & evil.exe`, "", sevHigh},
		{nt + `Winlogon\Shell`, files.Changed, `explorer.exe, x.exe`, "", sevHigh},
		{nt + `Image File Execution Options\sethc.exe\Debugger`, files.Added, `cmd.exe`, "", sevHigh},
		{`C:\Windows\System32\sethc.exe`, files.Changed, "", "sethc.exe was replaced by a command window", sevCritical},
		{`C:\Windows\System32\drivers\etc\hosts`, files.Changed, "", "hosts was changed", sevMedium},
	} {
		h := testHub(t)
		if c.msg == "" {
			c.msg = c.path
		}
		h.Ingest(localID, []Event{parseAgent(AgentLine{T: time.Now(), Prog: "files", UID: "0", File: c.path, Act: c.act, New: c.now, Msg: c.msg}, time.Now())})
		got := 0
		if len(h.alerts) == 1 {
			got = h.alerts[0].Sev
		}
		if got != c.sev || len(h.alerts) > 1 {
			t.Errorf("%s %s %s: %d, not %d", c.path, c.act, c.now, got, c.sev)
		}
	}
}

func TestLinuxFilesAreStillTheirOwnRule(t *testing.T) {
	h := testHub(t)
	h.devs["l"] = &Device{ID: "l", Kind: "agent"}
	h.Ingest("l", []Event{parseAgent(AgentLine{T: time.Now(), Prog: "files", File: "/etc/ld.so.preload", Msg: "/etc/ld.so.preload was added"}, time.Now())})
	if len(h.alerts) != 1 || h.alerts[0].Rule != "startup-file" || h.alerts[0].Sev != sevCritical {
		t.Errorf("%+v", h.alerts)
	}
}

func TestWatchedFolder(t *testing.T) {
	h := testHub(t)
	now := time.Now()
	for i := range 5 {
		h.Ingest(localID, []Event{parseAgent(folderLine(files.Change{Path: fmt.Sprintf("/srv/%d.txt", i), Act: files.Changed}, now), now)})
	}
	if len(h.alerts) != 1 || h.alerts[0].Count != 5 || h.alerts[0].Rule != "folder" {
		t.Fatalf("one folder, one alert: %+v", h.alerts)
	}
	for _, c := range []struct{ n, sev int }{{30, sevMedium}, {200, sevHigh}} {
		h := testHub(t)
		h.Ingest(localID, []Event{parseAgent(folderLine(files.Change{Path: "/srv", Act: files.Many, N: c.n, Msg: "many"}, now), now)})
		if len(h.alerts) != 1 || h.alerts[0].Sev != c.sev {
			t.Errorf("%d: %+v", c.n, h.alerts)
		}
	}
	if err := h.SetFolders("/a\n/a/b"); err == nil {
		t.Error("overlapping folders")
	}
	if err := h.SetFolders(" /a \n\n/b"); err != nil || strings.Join(h.set.Folders, " ") != "/a /b" {
		t.Error(err, h.set.Folders)
	}
}

// Runs the whole loop for a few seconds.
func TestWatchFilesLoop(t *testing.T) {
	h := testHub(t)
	d := t.TempDir()
	_ = os.WriteFile(d+"/a", []byte("1"), 0o600)
	if err := h.SetFolders(d); err != nil {
		t.Fatal(err)
	}
	go h.watchFiles()
	time.Sleep(6 * time.Second)
	_ = os.WriteFile(d+"/a", []byte("two"), 0o600)
	_ = h.SetFolders(d + "\n" + t.TempDir()) // a change of the list makes it look now
	time.Sleep(2 * time.Second)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.alerts) != 1 || !strings.Contains(h.alerts[0].Title, "was changed") {
		t.Errorf("%+v", h.alerts)
	}
}

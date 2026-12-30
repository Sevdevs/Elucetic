package win

import (
	"strings"
	"testing"

	"elucetic-watch/files"
)

func TestSay(t *testing.T) {
	const run = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\X`
	for _, c := range []struct {
		c         files.Change
		act, part string
	}{
		{files.Change{Path: run, Act: files.Added, New: `C:\x.exe`}, files.Added, `X now starts by itself at sign-in: C:\x.exe`},
		{files.Change{Path: run, Act: files.Changed, Old: `C:\app-1.2.3\x.exe`, New: `C:\app-1.3\x.exe`}, "updated", "x.exe"},
		{files.Change{Path: run, Act: files.Changed, Old: `C:\x.exe`, New: `C:\y.exe`}, files.Changed, "something else"},
		{files.Change{Path: `HKLM\a\Winlogon\Shell`, Act: files.Changed, Old: "explorer.exe", New: "e.exe"}, files.Changed, "was changed to e.exe (it was explorer.exe)"},
		{files.Change{Path: `C:\Windows\System32\sethc.exe`, Act: files.Changed, Old: "itself", New: same}, files.Changed, "sign-in screen"},
		{files.Change{Path: `C:\P\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk`, Act: files.Added, New: "ab"}, files.Added, "a.lnk was added: it starts by itself"},
		{files.Change{Path: `C:\Windows\System32\drivers\etc\hosts`, Act: files.Changed, Old: "1", New: "2"}, files.Changed, "hosts was changed"},
	} {
		if s := Say([]files.Change{c.c})[0]; s.Act != c.act || !strings.Contains(s.Msg, c.part) {
			t.Errorf("%+v", s)
		}
	}
}

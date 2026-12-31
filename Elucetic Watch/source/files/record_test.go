package files

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestRecordScript(t *testing.T) {
	on, off := RecordScript(true), RecordScript(false)
	for _, s := range []string{on, off} {
		if strings.Contains(s, `"`) || !strings.HasSuffix(s, "exit 3 }") { // it is passed on in single quotes
			t.Error(s)
		}
	}
	if strings.Count(on, "success:enable") != 2 || strings.Contains(on, "success:disable") || strings.Count(off, "success:disable") != 2 || strings.Contains(off, "success:enable") {
		t.Error(on, off)
	}
	p := os.Getenv("PWSH")
	if p == "" {
		t.Skip("no PowerShell")
	}
	for _, s := range []string{on, off, WhoScript([]string{`D:\Work`}, true), WhoScript([]string{`D:\Work`}, false)} {
		c := exec.Command(p, "-NoProfile", "-Command", `$e=$null; [void][Management.Automation.Language.Parser]::ParseInput($env:S, [ref]$null, [ref]$e); if ($e) { $e | Out-String; exit 1 }`)
		c.Env = append(os.Environ(), "S="+s, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1")
		if out, err := c.CombinedOutput(); err != nil {
			t.Error(string(out), err)
		}
	}
}

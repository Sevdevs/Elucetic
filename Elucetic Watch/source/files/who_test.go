package files

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWhoScript(t *testing.T) {
	on, off := WhoScript([]string{`D:\Work`, `D:\Ann's files`}, true), WhoScript([]string{`D:\Work`}, false)
	if !strings.Contains(on, `@('D:\Work', 'D:\Ann''s files')`) || strings.Contains(off, "success:enable") || !strings.Contains(off, "success:disable") || strings.Contains(on+off, `"`) || strings.Contains(on, "Set-Acl") {
		t.Error(on, off)
	}
	p := os.Getenv("PWSH")
	if p == "" {
		t.Skip("no PowerShell")
	}
	for _, s := range []string{on, off} {
		c := exec.Command(p, "-NoProfile", "-Command", `$e=$null; [void][Management.Automation.Language.Parser]::ParseInput($env:S, [ref]$null, [ref]$e); if ($e) { $e | Out-String; exit 1 }; $r = $env:S -replace '.*?(\$r = New-Object .*?\); )foreach.*', '$1'; Invoke-Expression $r; $r.FileSystemRights`)
		c.Env = append(os.Environ(), "S="+s, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1")
		out, err := c.CombinedOutput()
		t.Log(string(out))
		if err != nil {
			t.Error(err)
		}
	}
}

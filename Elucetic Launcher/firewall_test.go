package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestFirewallScript(t *testing.T) {
	on := firewallScript(`D:\Ann's tools\Elucetic.exe`, []int{9795, 9760}, true)
	off := firewallScript(`D:\Elucetic.exe`, nil, false)
	for _, want := range []string{`'D:\Ann''s tools\Elucetic.exe'`, "-LocalPort 9760,9795 ", "192.168.0.0/16", "-Action Allow"} {
		if !strings.Contains(on, want) {
			t.Error("missing", want)
		}
	}
	if strings.Contains(on+off, `"`) || strings.Contains(off, "New-NetFirewallRule") || strings.Contains(on, "Any") {
		t.Error(on, off)
	}
	p := os.Getenv("PWSH")
	if p == "" {
		t.Skip("no PowerShell")
	}
	for _, s := range []string{on, off} {
		c := exec.Command(p, "-NoProfile", "-Command", `$e=$null; [void][Management.Automation.Language.Parser]::ParseInput($env:S, [ref]$null, [ref]$e); if ($e) { $e | Out-String; exit 1 }`)
		c.Env = append(os.Environ(), "S="+s, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1")
		if out, err := c.CombinedOutput(); err != nil {
			t.Error(err, string(out))
		}
	}
}

func TestFirewallButton(t *testing.T) {
	ag, _, _ := farAway(t)
	var asked []bool
	have := false
	ag.ops.FirewallOpen = func() bool { return have }
	ag.ops.Firewall = func(p []int, open bool) error {
		if asked = append(asked, open); len(p) != len(remotePorts) || p[0] < 1024 {
			t.Error(p)
		}
		if len(asked) == 1 {
			return errors.New("you chose No")
		}
		have = open
		return nil
	}
	if s := ag.door.State(); s["firewall"] != false {
		t.Error(s["firewall"])
	}
	if err := ag.door.setFirewall(true); err == nil {
		t.Error("a no was taken for a yes")
	}
	if err := ag.door.setFirewall(true); err != nil || ag.door.State()["firewall"] != true {
		t.Error(err)
	}
	if err := ag.door.setFirewall(false); err != nil || ag.door.State()["firewall"] != false {
		t.Error(err)
	}
	ag.ops.Firewall = nil
	if err := ag.door.setFirewall(true); err == nil {
		t.Error("only on Windows")
	}
}

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestFolderScript(t *testing.T) {
	pw := os.Getenv("PWSH")
	if pw == "" {
		t.Skip("no PowerShell")
	}
	c := exec.Command(pw, "-NoProfile", "-Command", "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:S,[ref]$null,[ref]$e); $e.Count")
	c.Env = append(os.Environ(), "S="+folderScript)
	if out, err := c.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Error(string(out), err)
	}
}

// Rights given on the folder itself are not inherited: they have to be taken away by name.
func TestClosingTakesEveryGroupAway(t *testing.T) {
	c := closing(`F:\E`, "S-1-5-21-1")
	all := strings.Join(c[1], " ")
	for _, x := range openTo {
		if !strings.Contains(all, "*"+x) {
			t.Error(x, "keeps its rights")
		}
		if strings.Contains(strings.Join(c[0], " "), x+":") {
			t.Error(x, "is given rights")
		}
	}
	if !strings.Contains(strings.Join(c[0], " "), "*S-1-5-21-1:(OI)(CI)F") || c[2][1] != "/reset" {
		t.Error(c)
	}
}

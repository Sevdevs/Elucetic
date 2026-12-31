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

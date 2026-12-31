package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// firewallOpen says whether the rule is there. Reading needs no rights.
func firewallOpen() bool {
	c := exec.Command("netsh", "advfirewall", "firewall", "show", "rule", "name="+firewallRule, "dir=in")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return c.Run() == nil
}

// setFirewall asks for administrator rights, for this one thing.
func setFirewall(ports []int, open bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.Contains(exe, `"`) {
		return errors.New("Elucetic's folder has an odd name")
	}
	c := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference = 'Stop'; $p = Start-Process (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-Command','"+
			strings.ReplaceAll(firewallScript(exe, ports, open), "'", "''")+"'; exit $p.ExitCode")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	if out, err := c.CombinedOutput(); err != nil {
		if strings.TrimSpace(string(out)) != "" {
			return errors.New("Windows didn't allow it, or you chose No")
		}
		return errors.New("Windows Firewall didn't take it. Another security program may be in charge of the firewall on this PC")
	}
	return nil
}

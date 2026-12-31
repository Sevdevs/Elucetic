package main

// Windows Firewall, for the door in remote.go. Windows asks about it once, and somebody
// who closes that question has a door that looks open and isn't. The button on the page
// Other computers puts one rule in: this program, its own ports, from private networks.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const firewallRule = "Elucetic for other computers"

// firewallScript is for PowerShell as administrator. It has no double quote in it, because
// it is handed on inside one.
func firewallScript(exe string, ports []int, open bool) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	s := "$ErrorActionPreference = 'Stop'; try { Get-NetFirewallRule -DisplayName " + q(firewallRule) + " -ErrorAction SilentlyContinue | Remove-NetFirewallRule; "
	if open {
		p := make([]string, len(ports))
		for i, n := range slices.Sorted(slices.Values(ports)) {
			p[i] = strconv.Itoa(n)
		}
		// Rules that Windows made for this program itself: a no from its question goes before every yes.
		s += "Get-NetFirewallApplicationFilter | Where-Object { $_.Program -eq " + q(exe) + " } | Get-NetFirewallRule | Remove-NetFirewallRule; " +
			fmt.Sprintf("New-NetFirewallRule -DisplayName %s -Description 'Lets computers on private networks reach the sign-in page of Elucetic. Elucetic Home, Settings, Other computers.' "+
				"-Direction Inbound -Action Allow -Program %s -Protocol TCP -LocalPort %s -RemoteAddress 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10 | Out-Null; ", q(firewallRule), q(exe), strings.Join(p, ","))
	}
	return s + "exit 0 } catch { exit 3 }"
}

// farPorts are the ports the door can use, whichever apps are chosen later.
func (d *Door) farPorts() (out []int) {
	for _, p := range remotePorts {
		out = append(out, p+d.shift)
	}
	return
}

func (d *Door) setFirewall(open bool) error {
	if d.ag.ops.Firewall == nil {
		return errors.New("only on Windows")
	}
	return d.ag.ops.Firewall(d.farPorts(), open)
}

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var guardDir = "/run/elucetic-guard"

func guardHome() string { return guardDir }

func admin() bool { return os.Geteuid() == 0 }

const guardUnit = "/etc/systemd/system/elucetic-guard.service"

func guardInstall() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	conf, err := os.ReadFile(guardDir + "/guard.json")
	if err != nil {
		return err
	}
	// /run is empty after a restart, so the settings live in /etc.
	if err := os.WriteFile("/etc/elucetic-guard.json", conf, 0o644); err != nil {
		return err
	}
	unit := `[Unit]
Description=Elucetic guard (blocks the addresses that Elucetic Watch names)
After=network.target

[Service]
RuntimeDirectory=elucetic-guard
RuntimeDirectoryMode=0755
ExecStartPre=/bin/cp /etc/elucetic-guard.json /run/elucetic-guard/guard.json
ExecStart=` + self + ` guard -loop
ExecStopPost=-` + self + ` guard-clear
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
`
	if err := os.WriteFile(guardUnit, []byte(unit), 0o644); err != nil {
		return err
	}
	for _, a := range [][]string{{"daemon-reload"}, {"enable", "elucetic-guard"}, {"restart", "elucetic-guard"}} {
		if out, err := exec.Command("systemctl", a...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %s", a[0], strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func guardRemove() {
	_ = exec.Command("systemctl", "disable", "--now", "elucetic-guard").Run()
	_ = os.Remove(guardUnit)
	_ = os.Remove("/etc/elucetic-guard.json")
	_ = exec.Command("systemctl", "daemon-reload").Run()
}

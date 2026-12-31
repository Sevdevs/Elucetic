package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const updateUnit = "/etc/systemd/system/elucetic-agent-update.path"

// canUpdate: install.sh puts one of these there. systemd starts the update when the file
// "ready" was written; on Alpine cron looks every fifteen minutes.
func canUpdate() bool {
	return exists(updateUnit) || exists("/etc/periodic/15min/elucetic-agent-update")
}

func startUpdate() error { return nil }

func thisSwap() (swap, error) {
	self, err := os.Executable()
	if err != nil {
		return swap{}, err
	}
	// When this runs a second time after an update, Linux says "elucetic-agent.old (deleted)".
	exe := filepath.Join(filepath.Dir(self), "elucetic-agent")
	data := filepath.Dir(defaultConfig())
	do := func(verb string) func() error {
		return func() error {
			c := exec.Command("systemctl", verb, "elucetic-agent")
			if _, err := exec.LookPath("systemctl"); err != nil {
				c = exec.Command("rc-service", "elucetic-agent", verb)
			}
			if out, err := c.CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %s", c.Args[0], strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	return swap{from: filepath.Join(data, "update"), exe: exe, state: filepath.Join(data, "state.json"), stop: do("stop"), start: do("start"), patience: 3 * time.Minute,
		after: func(string) {
			if exists(guardUnit) { // the guard is this same program
				_ = exec.Command("systemctl", "restart", "elucetic-guard").Run()
			}
		}}, nil
}

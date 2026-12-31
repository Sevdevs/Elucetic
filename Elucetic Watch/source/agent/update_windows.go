package main

import (
	"os"
	"path/filepath"
	"time"
)

// updateService runs as Windows itself, but only for the minutes an update takes. The
// agent's account may start it, and do nothing else with it.
const updateService = "EluceticAgentUpdate"

func canUpdate() bool {
	return withServiceNamed(updateService, 4, func(uintptr) error { return nil }) == nil // to ask how it is
}

func startUpdate() error {
	return withServiceNamed(updateService, 0x10, func(h uintptr) error {
		if r, _, err := scStart.Call(h, 0, 0); r == 0 {
			return err
		}
		return nil
	})
}

func updatesOn(exe string) error {
	if err := createService(updateService, title+" Update", `"`+exe+`" apply-update`, 3, ""); err != nil {
		return err
	}
	_ = tool("sc.exe", "description", updateService, "Installs a newer Elucetic agent when Elucetic Watch has one, and only when it is signed with the Elucetic release key.")
	return tool("sc.exe", "sdset", updateService, "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCRP;;;"+serviceSID(serviceName)+")")
}

func thisSwap() (swap, error) {
	dir := home()
	exe, data := filepath.Join(dir, "elucetic-agent.exe"), filepath.Join(dir, "data")
	guarded := exists(filepath.Join(dir, "guard.json")) // the guard is this same program
	return swap{from: filepath.Join(data, "update"), exe: exe, state: filepath.Join(data, "state.json"), patience: 3 * time.Minute,
		stop: func() error {
			if guarded {
				guardPause(true)
			}
			return stopService()
		},
		start: func() error {
			if guarded {
				guardPause(false)
			}
			return startService()
		},
		after: func(v string) {
			_ = tool("reg.exe", "add", removeKey, "/v", "DisplayVersion", "/t", "REG_SZ", "/d", v, "/f")
		}}, os.MkdirAll(dir, 0o755)
}

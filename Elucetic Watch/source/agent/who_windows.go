package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"elucetic-watch/files"
)

// Programs that start are turned on from Windows' own policy; see the README.
func who(on, _ bool, roots []string) error {
	told := filepath.Join(filepath.Dir(defaultConfig()), "who.json")
	var before []string
	if b, err := os.ReadFile(told); err == nil {
		_ = json.Unmarshal(b, &before)
	}
	run := func(l []string, on bool) error {
		if out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", files.WhoScript(l, on)).CombinedOutput(); err != nil {
			return errors.New("Windows didn't do it. " + string(out))
		}
		return nil
	}
	if len(before) > 0 {
		if err := run(before, false); err != nil {
			return err
		}
		_ = os.Remove(told)
	}
	if !on {
		return nil
	}
	if len(roots) == 0 {
		return errors.New("there is no folder in " + filepath.Join(filepath.Dir(defaultConfig()), "folders.txt") + " yet")
	}
	if err := save(told, roots); err != nil { // first, so that who-off can always undo it
		return err
	}
	return run(roots, true)
}

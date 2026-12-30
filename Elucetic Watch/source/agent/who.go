package main

// "elucetic-agent who-on" has the system write down who changes the watched files, and
// "who-off" ends it. Only an administrator of this computer can: Watch can't ask for it.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"elucetic-watch/files"
)

func whoCommand(cmd string, args []string) (done bool, err error) {
	if cmd != "who-on" && cmd != "who-off" {
		return false, nil
	}
	if !admin() {
		return true, errors.New("this needs an administrator")
	}
	var l []string
	for _, s := range listed(filepath.Join(filepath.Dir(defaultConfig()), "folders.txt")) {
		if !strings.HasPrefix(strings.TrimSpace(s), "#") {
			l = append(l, s)
		}
	}
	roots, err := files.Clean(l)
	if err != nil {
		return true, fmt.Errorf("folders.txt: %w", err)
	}
	programs := len(args) > 0 && args[0] == "-programs"
	if err := who(cmd == "who-on", programs, roots); err != nil {
		return true, err
	}
	fmt.Println(map[bool]string{true: "Elucetic: from now on Watch is told who made a change.", false: "Elucetic: turned off."}[cmd == "who-on"])
	return true, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

package main

import (
	"os"
	"path/filepath"
	"strings"
)

const guardTask = "Elucetic Guard"

// guardHome is the folder this program is in: under Program Files, where only
// administrators can write, for the guard must not follow anybody else's files.
func guardHome() string {
	self, err := os.Executable()
	if err != nil {
		return home()
	}
	return filepath.Dir(self)
}

// guardInstall has Windows start the guard every minute, as Windows itself.
func guardInstall() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(self), strings.ToLower(filepath.Dir(home()))+`\`) {
		return errNotThere
	}
	if err := tool("schtasks.exe", "/create", "/f", "/tn", guardTask, "/sc", "minute", "/mo", "1", "/ru", "SYSTEM", "/rl", "HIGHEST", "/tr", `"`+self+`" guard`); err != nil {
		return err
	}
	return tool("schtasks.exe", "/run", "/tn", guardTask)
}

func guardRemove() { _ = tool("schtasks.exe", "/delete", "/f", "/tn", guardTask) }

type plain string

func (p plain) Error() string { return string(p) }

const errNotThere = plain("the program has to be under Program Files first")

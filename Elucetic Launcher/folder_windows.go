//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"
)

// folderOpen: may everybody, all who signed in to Windows, or the group Users change files
// here? Asked by number, since the groups have another name in every language.
func folderOpen(root string) bool {
	c := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", folderScript)
	c.Env = append(os.Environ(), "ELUCETIC_ROOT="+root)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := c.Output()
	return err == nil && strings.TrimSpace(string(out)) == "open"
}

func closeFolder(root string) error {
	me, err := user.Current()
	if err != nil {
		return err
	}
	for i, args := range closing(root, me.Uid) {
		c := exec.Command("icacls", args...)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
		if err := c.Run(); err != nil && i == 0 {
			return errors.New("Windows didn't allow it. The folder may belong to another account")
		} // what the rest achieved, the look afterwards says
	}
	return nil
}

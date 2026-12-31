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
	c := exec.Command("icacls", root, "/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	if _, err := c.CombinedOutput(); err != nil {
		return errors.New("Windows didn't allow it. The folder may belong to another account")
	}
	return nil
}

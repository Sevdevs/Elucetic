package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func toast(title, text, link string) {
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	c := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", toastScript)
	c.Env = append(os.Environ(), "ELU_TITLE="+title, "ELU_TEXT="+text, "ELU_LINK="+link)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = c.Run()
}

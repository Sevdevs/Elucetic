//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func forensicsOf(mods []App) *App {
	for i := range mods {
		if mods[i].ID == "forensics" && mods[i].dockerd() {
			return &mods[i]
		}
	}
	return nil
}

func composeRun(docker string, a App) inDocker {
	return func(in io.Reader, out io.Writer, args ...string) error {
		ctx, stop := context.WithTimeout(context.Background(), 30*time.Minute)
		defer stop()
		c := exec.CommandContext(ctx, docker, compose(a, args...)...)
		c.Dir = a.dir
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
		var said bytes.Buffer
		c.Stdin, c.Stdout, c.Stderr = in, out, &said
		if err := c.Run(); err != nil {
			return fmt.Errorf("%v %s", err, lastLines(said.String(), 2))
		}
		return nil
	}
}

// dumpHere is the Forensics part of a backup on this PC.
func dumpHere(mods []App) func(dir string) ([]string, error) {
	return func(dir string) ([]string, error) {
		a := forensicsOf(mods)
		if a == nil {
			return nil, nil
		}
		docker := findDocker()
		if _, up := alive(*a); docker == "" || !up {
			return nil, errors.New("Forensics isn't running")
		}
		return dumpForensics(composeRun(docker, *a), dir)
	}
}

// restoreHere finishes a restore once Forensics runs.
func restoreHere(ag *Agent) {
	from := filepath.Join(ag.root(), filepath.FromSlash(restoreHome), "new", filepath.FromSlash(fromDocker))
	if _, err := os.Stat(filepath.Join(from, dumpFile)); err != nil {
		return
	}
	a, docker := forensicsOf(ag.Mods), findDocker()
	if a == nil || docker == "" || ag.failed(a.ID) {
		bad("The cases of Forensics are not put back yet: it isn't running. It is tried again the next time Elucetic starts")
		return
	}
	step("Putting back the cases of Forensics")
	keep := filepath.Join(ag.root(), filepath.FromSlash(beforeHome), "forensics "+time.Now().Format("2006-01-02 150405"))
	if err := restoreForensics(composeRun(docker, *a), from, keep); err != nil {
		bad("The cases of Forensics could not be put back: %v", err)
		return
	}
	_ = os.RemoveAll(filepath.Join(ag.root(), filepath.FromSlash(restoreHome)))
	ok("The cases of Forensics are back")
}

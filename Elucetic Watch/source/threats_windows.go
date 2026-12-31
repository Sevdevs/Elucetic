//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"elucetic-watch/win"
)

func connections() []win.Conn { return win.Connections() }

// tellNames is what this program does when it is started with -names: it writes each name
// that this PC looks up, once. It is a program of its own because the way Windows tells
// this isn't official: whatever goes wrong, Watch goes on. It ends after an hour, and
// when Watch does.
func tellNames() {
	told, out := map[string]bool{}, bufio.NewWriter(os.Stdout)
	for end := time.Now().Add(time.Hour); time.Now().Before(end); time.Sleep(10 * time.Second) {
		l, err := win.LookedUp()
		if err != nil {
			fmt.Println("!" + err.Error())
			return
		}
		for _, n := range l {
			if n = strings.ToLower(n); !told[n] {
				told[n] = true
				fmt.Fprintln(out, n)
			}
		}
		fmt.Fprintln(out, ".")
		if out.Flush() != nil {
			return
		}
	}
}

// lookups reads what the other one tells, until it ends.
func lookups(each func(name string)) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(self, "-names")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	r, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	in := bufio.NewScanner(r)
	for in.Scan() {
		s := in.Text()
		if strings.HasPrefix(s, "!") {
			err = fmt.Errorf("%s", s[1:])
			continue
		}
		each(s)
	}
	_ = c.Wait()
	return err
}

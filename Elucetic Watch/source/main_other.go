//go:build !windows

package main

// On Linux and macOS: the same Watch without this PC's own logs. For
// development, and for a machine that is always on.

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

func main() {
	dir := flag.String("data", "watch-data", "where to keep the logs")
	sp := flag.Int("syslog", 0, "another syslog port than 514")
	ap := flag.Int("agents", 0, "another agent port than 8796")
	flag.Parse()
	fmt.Fprintln(os.Stderr, serve(*dir, *sp, *ap, func(u string) { fmt.Println("Elucetic Watch", version, "on", u) }))
	os.Exit(1)
}

func watchLocal(h *Hub, dir string) {
	h.Report(localID, "", nil, []Source{{Name: "Windows event logs", Note: "Only on Windows. Install the agent to watch this machine's own logs."}})
}

// Outside Windows only the rights of the file protect it.
func seal(b []byte) ([]byte, error)   { return b, nil }
func unseal(b []byte) ([]byte, error) { return b, nil }
func sealsItself() bool               { return false }

func allowSecurityLog() error         { return errors.New("only on Windows") }
func localGuard(string, bool) error   { return errors.New("only on Windows. On Linux, use the agent") }
func localGuardState() map[string]any { return nil }
func recordWho([]string, bool) error  { return errors.New("only on Windows") }
func recordPrograms(bool) error       { return errors.New("only on Windows") }
func recordsTasks() bool              { return true }

package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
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

// guardTaskXML: Windows starts the guard with the computer, as Windows itself, and looks
// every minute whether it still runs. On battery too, and for as long as it takes.
func guardTaskXML(self string) []byte {
	var p strings.Builder
	_ = xml.EscapeText(&p, []byte(self))
	s := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Author>Elucetic</Author><Description>Blocks the addresses that Elucetic Watch names, for a while, in Windows Firewall.</Description></RegistrationInfo>
<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger><TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
<Actions Context="Author"><Exec><Command>` + p.String() + `</Command><Arguments>guard -loop</Arguments></Exec></Actions>
</Task>`
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func guardInstall() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(self), strings.ToLower(filepath.Dir(home()))+`\`) {
		return errNotThere
	}
	f := filepath.Join(guardHome(), "task.xml")
	if err := os.WriteFile(f, guardTaskXML(self), 0o644); err != nil {
		return err
	}
	defer os.Remove(f)
	guardStop()
	if err := tool("schtasks.exe", "/create", "/f", "/tn", guardTask, "/xml", f); err != nil {
		return err
	}
	return tool("schtasks.exe", "/run", "/tn", guardTask)
}

// guardStop ends the one that runs, so that its program can be replaced or removed.
func guardStop() {
	if tool("schtasks.exe", "/end", "/tn", guardTask) == nil {
		time.Sleep(time.Second)
	}
}

// guardPause is for the moment in which the agent's program is replaced.
func guardPause(on bool) {
	if on {
		_ = tool("schtasks.exe", "/change", "/tn", guardTask, "/disable")
		guardStop()
		return
	}
	_ = tool("schtasks.exe", "/change", "/tn", guardTask, "/enable")
	_ = tool("schtasks.exe", "/run", "/tn", guardTask)
}

func guardRemove() {
	_ = tool("schtasks.exe", "/change", "/tn", guardTask, "/disable") // or the next minute starts it again
	guardStop()
	_ = tool("schtasks.exe", "/delete", "/f", "/tn", guardTask)
}

type plain string

func (p plain) Error() string { return string(p) }

const errNotThere = plain("the program has to be under Program Files first")

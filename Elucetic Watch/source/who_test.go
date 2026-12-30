package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"elucetic-watch/files"
)

func audited(user, path, prog string) Event {
	e, _, _ := parseWindows(fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4663</EventID><Level>0</Level><TimeCreated SystemTime="%s"/><Channel>Security</Channel><Computer>x</Computer></System><EventData><Data Name="SubjectUserName">%s</Data><Data Name="ObjectType">File</Data><Data Name="ObjectName">%s</Data><Data Name="ProcessName">%s</Data><Data Name="AccessMask">0x2</Data></EventData></Event>`, time.Now().UTC().Format(time.RFC3339Nano), user, path, prog))
	return e
}

func TestWhoChangedAFile(t *testing.T) {
	h := testHub(t)
	h.devs["w"], h.devs["l"] = &Device{ID: "w", Name: "w", Kind: "agent"}, &Device{ID: "l", Name: "l", Kind: "agent"}
	change := func(p string) Event {
		return parseAgent(folderLine(files.Change{Path: p, Act: files.Changed}, time.Now()), time.Now())
	}
	h.Ingest("w", []Event{audited("ann", `D:\Work\pay.xlsx`, `C:\Program Files\Office\EXCEL.EXE`), audited("bob", `D:\Work\in`, `C:\Windows\explorer.exe`)})
	h.Ingest("w", []Event{change(`D:\work\Pay.xlsx`), change(`D:\Work\in\moved.txt`), change(`D:\Work\other.txt`)})
	who := AgentLine{T: time.Now(), Prog: "who", UID: "0", Kind: "who", Msg: "x", F: map[string]string{"path": "/etc/passwd", "user": "ann as root", "with": "/usr/sbin/useradd"}}
	h.Ingest("l", []Event{parseAgent(who, time.Now()), parseAgent(AgentLine{T: time.Now(), Prog: "files", File: "/etc/passwd", Msg: "/etc/passwd was changed"}, time.Now())})
	all := titles(h)
	for _, want := range []string{"Pay.xlsx was changed by ann with EXCEL.EXE", "moved.txt was changed by bob with explorer.exe", "/etc/passwd was changed by ann as root with useradd"} {
		if !strings.Contains(all+fmt.Sprint(h.store.Search(Query{Limit: 50})), want) {
			t.Error("missing:", want, "in", all)
		}
	}
	for _, e := range h.store.Search(Query{Limit: 50}) {
		if e.Src == "who" || e.F["event"] == "4663" {
			t.Error("kept, though it says nothing by itself", e.Msg)
		}
		if strings.Contains(e.Msg, "other.txt") && e.User != "" {
			t.Error("nobody is known for this one", e.Msg)
		}
	}
	var evs []Event
	for i := range 40 {
		evs = append(evs, audited("mal", fmt.Sprintf(`D:\Work\f%d.locked`, i), `C:\Users\x\evil.exe`))
	}
	h.Ingest("w", append(evs, parseAgent(folderLine(files.Change{Path: `D:\Work`, Act: files.Many, N: 40, Msg: "40 files changed at once"}, time.Now()), time.Now())))
	if s := titles(h); !strings.Contains(s, "Most of it by mal with evil.exe") {
		t.Error(s)
	}
}

func TestWhoDoesNotFillTheMemory(t *testing.T) {
	h := testHub(t)
	e := audited("ann", `D:\x`, "p")
	e.Dev = "w"
	for i := range whoMost + 100 {
		e.raw["ObjectName"] = fmt.Sprint(`D:\`, i)
		h.whoSays(&e)
	}
	if n := len(h.who["w"]); n > whoMost {
		t.Error(n)
	}
}

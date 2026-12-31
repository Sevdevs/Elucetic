package main

// The folders in folders.txt, beside the agent's settings: one path a line. Only an
// administrator of this computer can change that list. Watch can't, on purpose: the
// agent takes no orders over the network.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"elucetic-watch/files"
)

func folders(dir string, out chan<- Line) {
	list, memory := filepath.Join(dir, "folders.txt"), filepath.Join(dir, "folders.json")
	var mem files.Memory
	if b, err := os.ReadFile(memory); err == nil {
		_ = json.Unmarshal(b, &mem)
	}
	told := map[string]string{}
	pace := time.Minute
	for ; ; time.Sleep(pace) {
		pace = time.Minute
		b, _ := os.ReadFile(list)
		var l []string
		for _, s := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(s), "#") {
				l = append(l, s)
			}
		}
		roots, err := files.Clean(l)
		if err != nil {
			if told[""] != err.Error() {
				say("folders.txt:", err)
				told[""] = err.Error()
			}
			continue
		}
		if len(roots) == 0 && len(mem.Roots) == 0 {
			continue
		}
		began := time.Now()
		m, cs, notes := files.Look(roots, mem, began)
		pace = files.Pace(time.Since(began))
		for r, n := range notes {
			if told[r] != n {
				say(r+":", n)
			}
		}
		told = notes
		if told == nil {
			told = map[string]string{}
		}
		if len(cs) > 0 { // remembered only once Watch has them
			sent := make(chan bool)
			time.Sleep(4 * time.Second) // who did it comes by way of another log
			for i, c := range cs {
				l := Line{T: time.Now(), Prog: "folder", UID: "0", File: c.Path, Act: c.Act, N: c.N, Msg: c.Msg, Sum: c.Sum}
				if l.Msg == "" {
					l.Msg = c.Path + " was " + c.Act
				}
				if i == len(cs)-1 {
					l.done = func(*State) { close(sent) }
				}
				out <- l
			}
			<-sent
		}
		if !m.Same(mem) {
			if err := save(memory, m); err != nil {
				say(err)
			}
		}
		mem = m
	}
}

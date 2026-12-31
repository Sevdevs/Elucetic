package main

// The folders to watch: those in folders.txt beside the agent's settings, one path a line,
// which only an administrator of this computer can change, and those that Watch names. The
// agent looks at them with its own few rights, and tells no more of a file than its name,
// its sum and that it changed.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"elucetic-watch/files"
)

// folderNote is what is wrong with the folders, for Watch.
var folderNote atomic.Value

func watchFolders(dir string) (l []string) {
	if b, err := os.ReadFile(filepath.Join(dir, "folders-watch.json")); err != nil || json.Unmarshal(b, &l) != nil {
		return nil
	}
	l, err := files.Remote(l, runtime.GOOS == "windows")
	if err != nil {
		return nil
	}
	return l
}

// takeFolders keeps the list that Watch sent, when it is another one than before.
func takeFolders(dir string, l []string) {
	l, err := files.Remote(l, runtime.GOOS == "windows")
	if err != nil {
		say("folders from Watch:", err)
		return
	}
	if slices.Equal(l, watchFolders(dir)) {
		return
	}
	if err := save(filepath.Join(dir, "folders-watch.json"), l); err != nil {
		say(err)
	}
}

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
		if fromWatch := watchFolders(dir); len(fromWatch) > 0 {
			if own, err := files.Clean(l); err == nil {
				l = files.Join(string(filepath.Separator), own, fromWatch)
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
		var n []string
		for r, s := range told {
			n = append(n, r+": "+s)
		}
		sort.Strings(n)
		folderNote.Store(strings.Join(n, "; "))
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

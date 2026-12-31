package main

// Watching files and what starts by itself, on this PC. The agent does the same for
// other computers and sends the changes as lines.

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"elucetic-watch/files"
	"elucetic-watch/logfile"
)

func (h *Hub) watchFiles() {
	time.Sleep(5 * time.Second)
	sp, fp := filepath.Join(h.dir, "starts.json"), filepath.Join(h.dir, "folders.json")
	var starts map[string]string
	var mem files.Memory
	if b, err := os.ReadFile(sp); err == nil {
		_ = json.Unmarshal(b, &starts)
	}
	if b, err := os.ReadFile(fp); err == nil {
		_ = json.Unmarshal(b, &mem)
	}
	var startsAt time.Time
	for {
		var evs []Event
		now := time.Now()
		next, lines, any := starts, []AgentLine(nil), false
		if now.Sub(startsAt) >= time.Minute {
			startsAt = now
			next, lines, any = startNews(starts)
		}
		for _, l := range lines {
			l.T = now
			evs = append(evs, parseAgent(l, now))
		}
		h.mu.Lock()
		roots := slices.Clone(h.set.Folders)
		h.mu.Unlock()
		m, cs, notes := files.Look(roots, mem, now)
		pace := files.Pace(time.Since(now))
		if len(cs) > 0 {
			time.Sleep(h.whoWait())
		}
		for _, c := range cs {
			evs = append(evs, parseAgent(folderLine(c, now), now))
		}
		h.mu.Lock()
		h.folderNotes = notes
		h.mu.Unlock()
		if len(evs) > 0 {
			h.Ingest(localID, evs)
			h.Save() // the events first: telling something twice is better than never
		}
		if any && (starts == nil || len(lines) > 0) {
			_ = writeFile(sp, next)
		}
		if any {
			starts = next
		}
		if !m.Same(mem) && (len(roots) > 0 || len(mem.Roots) > 0) {
			_ = writeFile(fp, m)
		}
		mem = m
		for range int(pace / time.Second) { // or sooner, when somebody changes the folders
			time.Sleep(time.Second)
			h.mu.Lock()
			same := slices.Equal(roots, h.set.Folders)
			h.mu.Unlock()
			if !same {
				break
			}
		}
	}
}

func folderLine(c files.Change, now time.Time) AgentLine {
	l := AgentLine{T: now, Prog: "folder", UID: "0", File: c.Path, Act: c.Act, N: c.N, Msg: c.Msg, Sum: c.Sum}
	if l.Msg == "" {
		l.Msg = c.Path + " was " + c.Act
	}
	return l
}

func (h *Hub) SetFolders(text string) error {
	l, err := files.Clean(strings.Split(text, "\n"))
	if err != nil {
		return err
	}
	for i, p := range l {
		l[i] = clean(p, 400)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.set.Folders, h.dirty = l, true
	return nil
}

// SetAfar sets the folders to watch on another computer with the agent, or on all of one
// kind when to is "windows" or "linux".
func (h *Hub) SetAfar(to, text string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	win := to == "windows"
	if d := h.devs[to]; d != nil && d.Kind == "agent" {
		win = isWindows(d)
	} else if to != "windows" && to != "linux" {
		return errors.New("choose a device with the agent")
	}
	l, err := files.Remote(strings.Split(text, "\n"), win)
	if err != nil {
		return err
	}
	if h.set.Afar == nil {
		h.set.Afar = map[string][]string{}
	}
	if h.set.Afar[to] = l; len(l) == 0 {
		delete(h.set.Afar, to)
	}
	h.dirty = true
	return nil
}

func isWindows(d *Device) bool {
	if d.Agent != nil && d.Agent.Arch != "" {
		return strings.HasPrefix(d.Agent.Arch, "windows-")
	}
	return d.Health != nil && strings.Contains(d.Health.OS, "Windows")
}

// afarFor is what one computer is told to watch.
func (h *Hub) afarFor(id string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.devs[id]
	if d == nil {
		return []string{}
	}
	all, sep := "linux", "/"
	if isWindows(d) {
		all, sep = "windows", `\`
	}
	l := files.Join(sep, h.set.Afar[all], h.set.Afar[id])
	return append([]string{}, l[:min(len(l), files.MaxRoots)]...)
}

var (
	reOddStart = regexp.MustCompile(`(?i)\\temp\\|\\users\\public\\|\\perflogs\\|powershell|pwsh|cmd(\.exe)?["\s]|%comspec%|mshta|[wc]script|rundll32|regsvr32|bitsadmin|certutil|https?://|\.(bat|cmd|vbs|vbe|js|jse|hta|ps1|scr|pif)\b`)
	reCleanUp  = regexp.MustCompile(`(?i)^"?[a-z]:\\windows\\system32\\cmd\.exe"? /q /c (del|rmdir|rd) [^&|<>^%]*$`) // OneDrive and others tidy up after an update this way
	reDeepPart = regexp.MustCompile(`(?i)\\winlogon\\|\\image file execution options\\|\\silentprocessexit\\|appinit_dlls$|\\control\\lsa\\|\\print\\monitors\\|\\bootexecute$|\\command processor\\`)
)

func checkStart(_ *Detector, e *Event) *Hit {
	if e.Kind != kStart || e.F["act"] == files.Deleted || e.F["act"] == "updated" {
		return nil
	}
	p, now := e.F["path"], e.F["now"]
	h := &Hit{Key: strings.ToLower(p), Title: e.Msg}
	switch {
	case strings.Contains(e.Msg, "replaced by a command window"):
		h.Sev = sevCritical
	case reDeepPart.MatchString(p):
		h.Sev = sevHigh
	case reCleanUp.MatchString(now) && strings.Contains(strings.ToLower(p), `\runonce\`):
		return nil
	case reOddStart.MatchString(now):
		h.Sev = sevHigh
	}
	return h
}

func checkFolder(_ *Detector, e *Event) *Hit {
	if e.Kind != kFile || e.Src != "folder" {
		return nil
	}
	p := e.F["path"]
	if e.F["act"] != files.Many {
		dir := p[:max(0, strings.LastIndexAny(p, `\/`))]
		return &Hit{Key: strings.ToLower(dir), Title: e.Msg}
	}
	h := &Hit{Key: "many " + strings.ToLower(p), Title: e.Msg}
	if times(e) >= 100 || strings.Contains(e.Msg, "the new ones end in") {
		h.Sev = sevHigh
	}
	return h
}

func (h *Hub) SetLogFiles(text string) error {
	l, err := logfile.Clean(strings.Split(text, "\n"))
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.set.LogFiles, h.dirty = l, true
	return nil
}

// notOwn leaves out every path that reaches one of Elucetic's own files.
func (h *Hub) notOwn(globs []string) (ok, own []string) {
	for _, g := range globs {
		fs, _ := filepath.Glob(g)
		if h.own != nil && slices.ContainsFunc(fs, h.own) {
			own = append(own, g)
		} else {
			ok = append(ok, g)
		}
	}
	return
}

func (h *Hub) watchLogs() {
	path := filepath.Join(h.dir, "logplaces.json")
	var places map[string]logfile.Place
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &places)
	}
	for ; ; time.Sleep(5 * time.Second) {
		h.mu.Lock()
		l := slices.Clone(h.set.LogFiles)
		h.mu.Unlock()
		if len(l) == 0 && len(places) == 0 {
			continue
		}
		l, own := h.notOwn(l)
		now, lines, notes := fileLines(l, places)
		for _, g := range own {
			notes[g] = "Elucetic never reads its own files this way"
		}
		at := time.Now()
		evs := make([]Event, 0, len(lines))
		for _, x := range lines {
			evs = append(evs, parseAgent(x, at))
		}
		if len(evs) > 0 {
			h.Ingest(localID, evs)
			h.Save()
		}
		h.mu.Lock()
		h.logNotes = notes
		h.mu.Unlock()
		if !maps.Equal(now, places) {
			_ = writeFile(path, now)
		}
		places = now
	}
}

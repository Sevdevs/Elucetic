package main

// The incident book. Each incident is one file. Every change also goes into its
// timeline, and each line of the timeline carries a hash of the line before it, so a
// line that was changed or removed afterwards shows.

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed playbooks.json
var playbooksJSON []byte

//go:embed countries.json
var countriesJSON []byte

type Step struct {
	Do  string `json:"do"`
	Why string `json:"why"`
}

type Practice struct {
	ID         string   `json:"id"`
	Level      string   `json:"level"`
	Type       string   `json:"type"`
	Title      string   `json:"title"`
	Sev        int      `json:"sev"`
	Summary    string   `json:"summary"`
	Events     []string `json:"events"`
	Indicators []string `json:"indicators"`
	Hint       string   `json:"hint"`
}

type Playbooks struct {
	Common map[string][]Step `json:"common"`
	Types  []struct {
		ID    string            `json:"id"`
		Name  string            `json:"name"`
		About string            `json:"about"`
		Steps map[string][]Step `json:"steps"`
	} `json:"types"`
	Practice []Practice `json:"practice"`
}

type Country struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Law       string `json:"law"`
	Authority string `json:"authority"`
	Link      string `json:"link"`
	Hours     int    `json:"hours,omitempty"`
	Limit     string `json:"limit"`
	People    string `json:"people"`
	How       string `json:"how"`
	Checked   string `json:"checked"`
}

var phases = []string{"understand", "contain", "remove", "recover", "learn"}
var sevNames = []string{"", "Low", "Medium", "High", "Critical"}

type Task struct {
	ID    string    `json:"id"`
	Phase string    `json:"phase"`
	Do    string    `json:"do"`
	Why   string    `json:"why,omitempty"`
	State string    `json:"state"` // open, done, skipped
	By    string    `json:"by,omitempty"`
	At    time.Time `json:"at"`
	Law   string    `json:"law,omitempty"` // the country whose rule this is
}

type Line struct {
	N    int       `json:"n"`
	T    time.Time `json:"t"`    // when it was written down
	When string    `json:"when"` // when it happened, if that was another time
	Who  string    `json:"who"`
	Kind string    `json:"kind"` // note, change, log
	Text string    `json:"text"`
	Hash string    `json:"hash"`
}

type Clue struct {
	Kind string `json:"kind"`
	V    string `json:"v"`
}

type Incident struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Type      string    `json:"type"`
	Sev       int       `json:"sev"`
	Status    string    `json:"status"` // open, closed
	Practice  bool      `json:"practice,omitempty"`
	Hint      string    `json:"hint,omitempty"`
	From      string    `json:"from,omitempty"`
	Found     time.Time `json:"found"`
	Contained time.Time `json:"contained"`
	Closed    time.Time `json:"closed"`
	Lead      string    `json:"lead"`
	Summary   string    `json:"summary"`
	Affected  string    `json:"affected"`
	Personal  string    `json:"personal"` // "", yes, no: was personal information exposed?
	People    string    `json:"people"`   // about how many
	Countries []string  `json:"countries"`
	Cause     string    `json:"cause"`
	Lessons   string    `json:"lessons"`
	Clues     []Clue    `json:"clues"`
	Tasks     []Task    `json:"tasks"`
	Timeline  []Line    `json:"timeline"`
	Stage     string    `json:"stage,omitempty"`   // new, active, waiting
	Came      time.Time `json:"came"`              // when it reached the queue: the clock starts here
	Taken     time.Time `json:"taken"`             // when somebody started on it
	Outcome   string    `json:"outcome,omitempty"` // real, harmless, false
	Device    string    `json:"device,omitempty"`  // the device in Watch it is about
	Links     []Link    `json:"links,omitempty"`
}

type Book struct {
	mu        sync.Mutex
	dir       string
	Incidents map[string]*Incident
	Broken    []string // files that could not be read
	Me        string
	Home      string // the country new incidents start with
	Play      Playbooks
	Countries []Country
	Targets   [5]Target
	homeDir   string          // Elucetic Home's folder, where the list of people is
	actMu     sync.Mutex      // held while somebody who is signed in does something
	actor     *gatePerson     // who that is
	taken     map[string]bool // inbox files that could not be deleted after use
}

var reID = regexp.MustCompile(`^(INC|PRAC)-\d{4}-\d{3,}$`)

func OpenBook(dir string) (*Book, error) {
	b := &Book{dir: dir, Incidents: map[string]*Incident{}, taken: map[string]bool{}}
	if err := json.Unmarshal(playbooksJSON, &b.Play); err != nil {
		return nil, err
	}
	var c struct{ Countries []Country }
	if err := json.Unmarshal(countriesJSON, &c); err != nil {
		return nil, err
	}
	b.Countries = c.Countries
	for _, d := range []string{"incidents", "inbox"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
		var s struct {
			Me, Home string
			Targets  [5]Target
		}
		if json.Unmarshal(raw, &s) == nil {
			b.Me, b.Home, b.Targets = s.Me, s.Home, s.Targets
		}
	}
	es, err := os.ReadDir(filepath.Join(dir, "incidents"))
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, "incidents", e.Name()))
		var i Incident
		if err == nil {
			err = json.Unmarshal(raw, &i)
		}
		if err != nil || i.ID+".json" != e.Name() || !reID.MatchString(i.ID) {
			b.Broken = append(b.Broken, e.Name())
			continue
		}
		b.Incidents[i.ID] = &i
	}
	return b, nil
}

func clean(s string, max int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), "�")
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if (r < 32 && r != '\n' && r != '\t') || r == 127 {
			return -1
		}
		return r
	}, s))
	if len(s) > max {
		s = s[:max]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "…"
	}
	return s
}

func newID() string { b := make([]byte, 5); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func writeFile(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

func (b *Book) save(i *Incident) error {
	return writeFile(filepath.Join(b.dir, "incidents", i.ID+".json"), i)
}

func (b *Book) who() string {
	if p := b.me(); p.Name != "You" {
		return p.Name
	}
	return "Someone"
}

// ---- the timeline --------------------------------------------------------------

func lineHash(before string, l Line) string {
	l.Hash = ""
	raw, _ := json.Marshal(l)
	s := sha256.Sum256(append([]byte(before+"\n"), raw...))
	return hex.EncodeToString(s[:])
}

func (i *Incident) add(who, kind, when, text string) {
	l := Line{N: len(i.Timeline) + 1, T: time.Now().UTC().Truncate(time.Second), When: clean(when, 60), Who: who, Kind: kind, Text: clean(text, 8000)}
	before := i.ID
	if n := len(i.Timeline); n > 0 {
		before = i.Timeline[n-1].Hash
	}
	l.Hash = lineHash(before, l)
	i.Timeline = append(i.Timeline, l)
}

// Intact returns 0, or the number of the first line that isn't as it was written.
func (i *Incident) Intact() int {
	before := i.ID
	for n, l := range i.Timeline {
		if l.N != n+1 || l.Hash != lineHash(before, l) {
			return n + 1
		}
		before = l.Hash
	}
	return 0
}

// ---- incidents -----------------------------------------------------------------

func (b *Book) typeName(id string) string {
	for _, t := range b.Play.Types {
		if t.ID == id {
			return t.Name
		}
	}
	return ""
}

func (b *Book) country(id string) *Country {
	for k := range b.Countries {
		if b.Countries[k].ID == id {
			return &b.Countries[k]
		}
	}
	return nil
}

func (b *Book) nextID(practice bool, now time.Time) string {
	pre := "INC"
	if practice {
		pre = "PRAC"
	}
	pre = fmt.Sprintf("%s-%d-", pre, now.Year())
	max := 0
	names := append([]string(nil), b.Broken...) // a damaged file keeps its number
	for id := range b.Incidents {
		names = append(names, id)
	}
	for _, id := range names {
		var n int
		if strings.HasPrefix(id, pre) {
			if _, err := fmt.Sscanf(id[len(pre):], "%d", &n); err == nil && n > max {
				max = n
			}
		}
	}
	return fmt.Sprintf("%s%03d", pre, max+1)
}

// steps fills in the playbook of the incident's type. Steps already dealt with stay.
func (b *Book) steps(i *Incident) {
	keep := []Task{}
	have := map[string]bool{}
	for _, t := range i.Tasks {
		if t.State != "open" || t.Why == "" || t.Law != "" {
			keep = append(keep, t)
			have[t.Do] = true
		}
	}
	for _, t := range b.Play.Types {
		if t.ID != i.Type {
			continue
		}
		for _, p := range phases {
			for _, s := range append(append([]Step{}, t.Steps[p]...), b.Play.Common[p]...) {
				if !have[s.Do] {
					keep = append(keep, Task{ID: newID(), Phase: p, Do: s.Do, Why: s.Why, State: "open"})
				}
			}
		}
	}
	i.Tasks = keep
	i.order()
}

func (i *Incident) order() {
	at := func(p string) int {
		for n, x := range phases {
			if x == p {
				return n
			}
		}
		return len(phases)
	}
	sort.SliceStable(i.Tasks, func(a, c int) bool { return at(i.Tasks[a].Phase) < at(i.Tasks[c].Phase) })
}

// duties keeps the reporting steps in line with the countries and the answer about
// personal information.
func (b *Book) duties(i *Incident) {
	want := map[string]bool{}
	if i.Personal == "yes" {
		for _, c := range i.Countries {
			want[c] = true
		}
	}
	keep := i.Tasks[:0:0]
	have := map[string]bool{}
	for _, t := range i.Tasks {
		if t.Law != "" && !want[t.Law] && t.State == "open" {
			continue
		}
		keep = append(keep, t)
		have[t.Law] = true
	}
	for _, id := range i.Countries {
		c := b.country(id)
		if c == nil || !want[id] || have[id] {
			continue
		}
		keep = append(keep, Task{ID: newID(), Phase: "contain", State: "open", Law: id, Do: c.Name + ": tell the " + strings.TrimPrefix(c.Authority, "The "), Why: c.Limit + " " + c.How},
			Task{ID: newID(), Phase: "contain", State: "open", Law: id, Do: c.Name + ": tell the people affected", Why: c.People})
	}
	i.Tasks = keep
	i.order()
}

func (b *Book) New(title, typ, summary string, sev int) (*Incident, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := Incident{Title: title, Type: typ, Summary: summary, Sev: sev, Stage: "active"}
	if i.Lead = b.who(); i.Lead == "Someone" {
		i.Lead = ""
	}
	return b.create(i, nil)
}

func (b *Book) create(i Incident, lines []Line) (*Incident, error) {
	now := time.Now().UTC().Truncate(time.Second)
	i.Title = clean(i.Title, 160)
	if i.Title == "" {
		return nil, errors.New("give the incident a title")
	}
	if b.typeName(i.Type) == "" {
		return nil, errors.New("choose what kind of incident this is")
	}
	if i.Sev < 1 || i.Sev > 4 {
		return nil, errors.New("choose how serious it is")
	}
	i.ID, i.Status, i.Came = b.nextID(i.Practice, now), "open", now
	if i.Stage == "active" {
		i.Taken = now
	}
	if i.Found.IsZero() || i.Found.After(now) {
		i.Found = now
	}
	i.Summary, i.Affected = clean(i.Summary, 8000), clean(i.Affected, 2000)
	if b.Home != "" {
		i.Countries = []string{b.Home}
	}
	b.steps(&i)
	what := "Incident opened"
	if i.From != "" {
		what += " from an alert in " + i.From
	}
	i.add(b.who(), "change", "", what+": "+i.Title+". "+sevNames[i.Sev]+".")
	for _, l := range lines {
		i.add(l.Who, l.Kind, l.When, l.Text)
	}
	if err := b.save(&i); err != nil {
		return nil, err
	}
	b.Incidents[i.ID] = &i
	return &i, nil
}

func (b *Book) StartPractice(id string) (*Incident, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.Play.Practice {
		if p.ID == id {
			i := Incident{Title: p.Title, Type: p.Type, Sev: p.Sev, Summary: p.Summary, Practice: true, Hint: p.Hint, Stage: "active"}
			if i.Lead = b.who(); i.Lead == "Someone" {
				i.Lead = ""
			}
			for _, v := range p.Indicators {
				i.Clues = append(i.Clues, Clue{clueKind(v), v})
			}
			var ls []Line
			for _, e := range p.Events {
				ls = append(ls, Line{Who: "Practice", Kind: "log", Text: e})
			}
			return b.create(i, ls)
		}
	}
	return nil, errors.New("no such practice incident")
}

// change runs one edit on an incident and saves it; if saving fails, nothing changed.
func (b *Book) change(id string, fn func(i *Incident) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.edit(id, fn)
}

func (b *Book) edit(id string, fn func(i *Incident) error) error {
	was := b.Incidents[id]
	if was == nil {
		return errors.New("that incident doesn't exist any more")
	}
	raw, err := json.Marshal(was)
	if err != nil {
		return err
	}
	var i Incident
	if err := json.Unmarshal(raw, &i); err != nil {
		return err
	}
	if err := fn(&i); err != nil {
		return err
	}
	if err := b.save(&i); err != nil {
		return err
	}
	b.Incidents[id] = &i
	return nil
}

var fieldNames = map[string]string{"title": "Title", "summary": "What happened", "affected": "Affected", "outcome": "Outcome", "cause": "Cause", "lessons": "Lessons", "people": "Number of people", "type": "Type", "sev": "Severity", "personal": "Personal information involved", "countries": "Countries"}

// Set changes one field and writes the change in the timeline.
func (b *Book) Set(id, field, v string) error {
	return b.change(id, func(i *Incident) error {
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		v = clean(v, 8000)
		var p *string
		show := func(s string) string { return s }
		switch field {
		case "title":
			if p = &i.Title; v == "" {
				return errors.New("give the incident a title")
			}
		case "summary":
			p = &i.Summary
		case "affected":
			p = &i.Affected
		case "outcome":
			if p = &i.Outcome; outcomes[v] == "" {
				return errors.New("choose how it turned out")
			}
			show = func(s string) string { return outcomes[s] }
		case "cause":
			p = &i.Cause
		case "lessons":
			p = &i.Lessons
		case "people":
			p = &i.People
		case "personal":
			if p = &i.Personal; v != "" && v != "yes" && v != "no" {
				return errors.New("choose yes, no or not sure")
			}
			show = func(s string) string {
				if s == "" {
					return "not sure"
				}
				return s
			}
		case "type":
			if p = &i.Type; b.typeName(v) == "" {
				return errors.New("choose what kind of incident this is")
			}
			show = b.typeName
		case "sev":
			n := strings.Index("01234", v)
			if len(v) != 1 || n < 1 {
				return errors.New("choose how serious it is")
			}
			if n < i.Sev && i.Sev >= 3 && (!i.Practice || i.From != "") { // or closing it would be only two clicks away
				if b.me().check("serious") != nil {
					return errors.New("a " + roleNames[b.me().Role] + " can't make something high or critical less serious. Ask a senior analyst or an administrator")
				}
			}
			if n != i.Sev {
				i.add(b.who(), "change", "", "Severity: "+sevNames[i.Sev]+" → "+sevNames[n])
				i.Sev = n
			}
			return nil
		case "countries":
			ids, names := []string{}, []string{}
			for _, c := range strings.Split(v, ",") {
				if x := b.country(c); x != nil {
					ids, names = append(ids, c), append(names, x.Name)
				}
			}
			if strings.Join(ids, ",") != strings.Join(i.Countries, ",") {
				i.Countries = ids
				i.add(b.who(), "change", "", "Countries: "+strings.Join(names, ", "))
				b.duties(i)
			}
			return nil
		default:
			return errors.New("no such field")
		}
		if *p == v {
			return nil
		}
		old := *p
		*p = v
		text := fieldNames[field] + ": " + show(v)
		if old != "" && len(old) < 200 && len(v) < 200 {
			text = fieldNames[field] + ": " + show(old) + " → " + show(v)
		}
		if v == "" && field != "personal" && field != "outcome" {
			text = fieldNames[field] + " cleared"
		}
		i.add(b.who(), "change", "", text)
		if field == "type" {
			b.steps(i)
		}
		if field == "personal" {
			b.duties(i)
		}
		return nil
	})
}

func (b *Book) Note(id, text, when string) error {
	return b.change(id, func(i *Incident) error {
		if clean(text, 8000) == "" {
			return errors.New("write something first")
		}
		i.add(b.who(), "note", when, text)
		return nil
	})
}

func (b *Book) SetTask(id, task, state string) error {
	return b.change(id, func(i *Incident) error {
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		for n := range i.Tasks {
			t := &i.Tasks[n]
			if t.ID != task {
				continue
			}
			word := map[string]string{"open": "Not done after all: ", "done": "Done: ", "skipped": "Skipped: "}[state]
			if word == "" {
				return errors.New("no such state")
			}
			if t.State == state {
				return nil
			}
			if i.stage() == "new" {
				i.start(b.who())
			}
			t.State, t.By, t.At = state, b.who(), time.Now().UTC().Truncate(time.Second)
			i.add(b.who(), "change", "", word+t.Do)
			if i.Contained.IsZero() && state != "open" && i.phaseDone("contain") {
				i.Contained = t.At
				i.add(b.who(), "change", "", "All containment steps are dealt with")
			} else if state == "open" && t.Phase == "contain" {
				i.Contained = time.Time{}
			}
			return nil
		}
		return errors.New("no such step")
	})
}

// phaseDone: the reporting steps don't count, they don't stop the damage.
func (i *Incident) phaseDone(p string) bool {
	for _, t := range i.Tasks {
		if t.Phase == p && t.State == "open" && t.Law == "" {
			return false
		}
	}
	return true
}

func (b *Book) AddTask(id, phase, do string) error {
	return b.change(id, func(i *Incident) error {
		do = clean(do, 300)
		ok := false
		for _, p := range phases {
			ok = ok || p == phase
		}
		if do == "" || !ok {
			return errors.New("write what has to be done")
		}
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		i.Tasks = append(i.Tasks, Task{ID: newID(), Phase: phase, Do: do, State: "open"})
		i.order()
		i.add(b.who(), "change", "", "New step: "+do)
		return nil
	})
}

var (
	reHash = regexp.MustCompile(`^([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
	reMail = regexp.MustCompile(`^\S+@\S+\.\S+$`)
	reHost = regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`)
)

func clueKind(v string) string {
	if _, err := netip.ParseAddr(v); err == nil {
		return "Address"
	}
	switch {
	case reHash.MatchString(v):
		return "File hash"
	case reMail.MatchString(v):
		return "Email"
	case reHost.MatchString(v):
		return "Domain"
	}
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		return "Link"
	}
	return "Other"
}

func (b *Book) Clue(id, v string, remove bool) error {
	return b.change(id, func(i *Incident) error {
		if v = clean(v, 500); v == "" {
			return errors.New("type an address, link, file hash or name")
		}
		if i.Status == "closed" {
			return errors.New("this incident is closed: open it again to change it")
		}
		for n, c := range i.Clues {
			if c.V == v {
				if remove {
					i.Clues = append(i.Clues[:n:n], i.Clues[n+1:]...)
					i.add(b.who(), "change", "", "Clue removed: "+v)
					return nil
				}
				return errors.New("that is already in the list")
			}
		}
		if remove {
			return nil
		}
		i.Clues = append(i.Clues, Clue{clueKind(v), v})
		i.add(b.who(), "change", "", "Clue added: "+v)
		return nil
	})
}

func (b *Book) Status(id, to string) error {
	return b.change(id, func(i *Incident) error {
		switch {
		case to == "closed" && i.Status == "open":
			if i.Cause == "" {
				return errors.New("before closing, write down the cause, even if it is \"unknown\"")
			}
			for _, t := range i.Tasks {
				if t.Law != "" && t.State == "open" {
					return errors.New("a reporting step is still open: " + t.Do + ". Do it, or skip it if it doesn't apply")
				}
			}
			if i.Sev >= 3 && (!i.Practice || i.From != "") {
				if err := b.me().check("serious"); err != nil {
					return err
				}
			}
			i.Status, i.Closed = "closed", time.Now().UTC().Truncate(time.Second)
			if i.Taken.IsZero() {
				i.Taken = i.Closed
			}
			i.add(b.who(), "change", "", "Incident closed. Outcome: "+strings.ToLower(outcomes[i.Outcome][:1])+outcomes[i.Outcome][1:])
		case to == "open" && i.Status == "closed":
			i.Status, i.Closed, i.Stage = "open", time.Time{}, "active"
			i.add(b.who(), "change", "", "Incident opened again")
		}
		return nil
	})
}

// Delete removes a practice incident. Real ones stay: they are a record.
func (b *Book) Delete(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := b.Incidents[id]
	if i == nil {
		return errors.New("that incident doesn't exist any more")
	}
	if !i.Practice {
		return errors.New("only practice incidents can be deleted: a real one is a record")
	}
	if err := os.Remove(filepath.Join(b.dir, "incidents", id+".json")); err != nil {
		return err
	}
	delete(b.Incidents, id)
	return nil
}

func (b *Book) Settings(me, home string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if home != "" && b.country(home) == nil {
		return errors.New("choose a country from the list")
	}
	b.Me, b.Home = clean(me, 60), home
	return b.saveSettings()
}

func (b *Book) saveSettings() error {
	return writeFile(filepath.Join(b.dir, "settings.json"), map[string]any{"me": b.Me, "home": b.Home, "targets": b.Targets})
}

// ---- alerts handed over by Watch -------------------------------------------------

var ruleTypes = map[string]string{"slow-guess": "break-in", "many-from": "break-in", "log-cleared": "break-in", "logging-off": "break-in", "startup-file": "break-in", "gateway": "break-in", "break-in": "break-in", "brute-force": "break-in", "spray": "break-in", "locked": "break-in", "root-login": "break-in", "new-admin": "break-in", "new-user": "break-in",
	"after-hours": "break-in", "sudo-risky": "break-in", "sudo-fail": "break-in", "malware": "malware", "bad-script": "malware", "bad-command": "malware", "av-off": "malware", "new-service": "malware"}

var (
	reLink    = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>|)\]};,]+`)
	reAnyHash = regexp.MustCompile(`\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b`)
)

// cluesIn finds what points to the attacker in one log line: the other side's
// address, the file, and any links and file hashes in the text.
func cluesIn(addr, file, msg string) (out []Clue) {
	if addr = clean(addr, 100); addr != "" {
		out = append(out, Clue{clueKind(addr), addr})
	}
	if file = clean(file, 500); file != "" {
		out = append(out, Clue{"File", file})
	}
	for _, v := range reLink.FindAllString(msg, 10) {
		out = append(out, Clue{"Link", clean(strings.TrimRight(v, "."), 500)})
	}
	for _, v := range reAnyHash.FindAllString(msg, 10) {
		out = append(out, Clue{"File hash", strings.ToLower(v)})
	}
	return
}

// Inbox turns the files Watch left into incidents. The same alert never makes two.
func (b *Book) Inbox() {
	b.actMu.Lock()
	defer b.actMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	box := filepath.Join(b.dir, "inbox")
	es, _ := os.ReadDir(box)
	// In the order they were sent, not by name.
	sort.SliceStable(es, func(x, y int) bool {
		a, e1 := es[x].Info()
		c, e2 := es[y].Info()
		return e1 == nil && e2 == nil && a.ModTime().Before(c.ModTime())
	})
	for _, e := range es {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "watch-") || !strings.HasSuffix(e.Name(), ".json") || b.taken[e.Name()] {
			continue
		}
		p := filepath.Join(box, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) > 4<<20 {
			continue
		}
		var q struct {
			Device, Address string
			Owner, By       string
			Practice        bool
			Rule            struct{ Name, What, Do string }
			Alert           struct {
				ID, Rule, Title string
				Sev             int
				First           time.Time
				Events          []struct {
					T    time.Time
					Src  string
					User string
					IP   string
					Msg  string
					F    map[string]string
				}
			}
		}
		if json.Unmarshal(raw, &q) != nil || q.Alert.Title == "" {
			_ = os.Rename(p, p+".unreadable")
			continue
		}
		typ := ruleTypes[q.Alert.Rule]
		if typ == "" {
			typ = "other"
		}
		var ls []Line
		var clues []Clue
		for _, x := range q.Alert.Events {
			if len(ls) < 30 {
				ls = append(ls, Line{Who: "Elucetic Watch", Kind: "log", When: x.T.Local().Format("2 Jan 2006 15:04:05"), Text: x.Src + ": " + x.Msg})
			}
			clues = append(clues, cluesIn(x.IP, x.F["path"], x.Msg)...)
		}
		link := Link{App: "watch", Kind: "alert", Title: q.Alert.Title, URL: "http://127.0.0.1:8795/#alert=" + q.Alert.ID, Sev: min(max(q.Alert.Sev, 1), 4)}
		linked := q.Alert.ID != "" && goodLink(&link) == nil
		about := q.Rule.What + "\n\nCheck first: " + q.Rule.Do
		used := func(err error) {
			if err == nil && os.Remove(p) != nil {
				b.taken[e.Name()] = true
			}
		}
		if q.By = clean(q.By, 60); q.By == "" || q.By == "You" {
			q.By = "Elucetic Watch"
		}
		// Alerts about one device belong together: it is probably one attack.
		if old := b.joins(q.Device, q.Practice, time.Now()); old != nil && linked {
			used(b.edit(old.ID, func(i *Incident) error {
				if !i.link(link, q.By) {
					return nil // it was sent twice
				}
				i.add(q.By, "change", "", "Another alert from Elucetic Watch belongs to this: "+link.Title+". "+sevNames[link.Sev]+".")
				n := 0
				for _, l := range ls {
					if n < 10 && !i.has(l) { // two rules often fire on the same lines
						i.add(l.Who, l.Kind, l.When, l.Text)
						n++
					}
				}
				i.clues(clues)
				if link.Sev > i.Sev {
					i.add("Elucetic Watch", "change", "", "Severity: "+sevNames[i.Sev]+" → "+sevNames[link.Sev])
					i.Sev = link.Sev
					i.rename(link.Title, about)
				}
				if i.Type == "other" && typ != "other" {
					i.Type = typ
					b.steps(i)
				}
				return nil
			}))
			continue
		}
		i := Incident{Title: q.Alert.Title, Type: typ, Sev: link.Sev, From: "Elucetic Watch", Practice: q.Practice, Found: q.Alert.First.UTC().Truncate(time.Second), Stage: "new", Lead: clean(q.Owner, 60), Device: clean(q.Device, 100),
			Affected: strings.TrimSpace(q.Device + " " + q.Address), Summary: about}
		if linked {
			i.link(link, q.By)
		}
		i.clues(clues)
		_, err = b.create(i, ls)
		used(err)
	}
}

// clues adds what isn't in the list yet.
func (i *Incident) clues(cs []Clue) {
	for _, c := range cs {
		have := false
		for _, x := range i.Clues {
			have = have || x.V == c.V
		}
		if !have && len(i.Clues) < 60 {
			i.Clues = append(i.Clues, c)
		}
	}
}

// rename gives the incident the name of the worst alert in it, unless a person
// already gave it a name or a description of their own.
func (i *Incident) rename(title, about string) {
	named, told := true, false
	for _, l := range i.Links {
		if l.App == "watch" && l.Title == i.Title {
			named = false
		}
	}
	for _, l := range i.Timeline {
		told = told || (l.Kind == "change" && strings.HasPrefix(l.Text, fieldNames["summary"]))
	}
	if !named {
		i.add("Elucetic Watch", "change", "", "Title: "+i.Title+" → "+title)
		i.Title = title
		if !told {
			i.Summary = clean(about, 8000)
		}
	}
}

func (i *Incident) has(x Line) bool {
	for _, l := range i.Timeline {
		if l.Kind == x.Kind && l.When == x.When && l.Text == clean(x.Text, 8000) {
			return true
		}
	}
	return false
}

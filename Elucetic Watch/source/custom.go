package main

// What people add to Watch themselves: saved searches, their own rules, what
// should happen by itself when an alert comes in, and dashboards.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"elucetic-watch/kql"
)

type Search struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Query string `json:"query"`
	Hours int    `json:"hours"`
	By    string `json:"by,omitempty"` // the number of whoever made it
}

// Custom is a rule somebody wrote: a search that runs by itself.
type Custom struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	What   string    `json:"what"`
	Do     string    `json:"do"`
	Attack string    `json:"attack"`
	Query  string    `json:"query"`
	Sev    int       `json:"sev"`
	Every  int       `json:"every"` // minutes between runs
	Back   int       `json:"back"`  // minutes it looks back
	Over   int       `json:"over"`  // more rows than this
	Each   bool      `json:"each"`  // an alert for every row, not one for all
	On     bool      `json:"on"`
	By     string    `json:"by,omitempty"`
	Ran    time.Time `json:"ran"`
	Found  int       `json:"found"`
	Error  string    `json:"error,omitempty"`
}

// Auto is "when this comes in, do that".
type Auto struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	On    bool   `json:"on"`
	Rule  string `json:"rule"` // empty: any
	Sev   int    `json:"sev"`  // at least
	Dev   string `json:"dev"`  // empty: any
	Text  string `json:"text"` // in the title
	Do    string `json:"do"`   // notify, respond, severity, close
	Value string `json:"value"`
	Runs  int    `json:"runs"`
}

type Tile struct {
	Title string `json:"title"`
	Query string `json:"query"`
	Draw  string `json:"draw"` // number, table, bar, column, line, pie
	Hours int    `json:"hours"`
	Wide  bool   `json:"wide"`
}

type Board struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Tiles []Tile `json:"tiles"`
	By    string `json:"by,omitempty"`
}

// Found is what a person's own rule found: the rows behind the alert.
type Found struct {
	Cols []kql.Col `json:"cols"`
	Rows [][]any   `json:"rows"`
	Mark string    `json:"mark"` // to tell when it is the same again
}

const maxQuery = 20000

// rule finds a rule by its number, Watch's own or somebody's. The hub is locked.
func (h *Hub) rule(id string) *Rule {
	if r := ruleByID(id); r != nil {
		return r
	}
	for _, c := range h.set.Custom {
		if c.ID == id {
			r := &Rule{ID: c.ID, Name: c.Name, What: c.What, Do: c.Do, Attack: c.Attack, Sev: c.Sev}
			if r.What == "" {
				r.What = "Your own rule found this."
			}
			if r.Do == "" {
				r.Do = "Look at the rows it found, then search around that time for what else happened."
			}
			return r
		}
	}
	return h.sigmaRule(id)
}

func hours(n int, most int) time.Time {
	if n <= 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(min(n, most)) * time.Hour)
}

type forRule struct{}

var ruleTime = context.WithValue(context.Background(), forRule{}, true)

// askFor lets one person run two searches at a time; the rest of theirs wait. So one person
// with a slow search, or a page full of them, never takes every place.
func (h *Hub) askFor(ctx context.Context, who string) (done func(), err error) {
	h.mu.Lock()
	mine := h.asker[who]
	if mine == nil {
		mine = make(chan struct{}, 2)
		h.asker[who] = mine
	}
	h.mu.Unlock()
	select {
	case mine <- struct{}{}:
		return func() { <-mine }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *Hub) query(ctx context.Context, q string, from time.Time, rows int) (*kql.Result, error) {
	if len(q) > maxQuery {
		return nil, &kql.Error{Msg: "this search is too long", Line: 1, Col: 1}
	}
	// A few at a time, so that searches can't slow down watching. Rules have a place of their own.
	place := h.asking
	if ctx.Value(forRule{}) != nil {
		place = h.checking
	}
	select {
	case place <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-place }()
	return kql.Run(ctx, q, h.tables(), kql.Options{From: from, MaxRows: rows})
}

// ---- running the rules ---------------------------------------------------------

func (h *Hub) runCustom(now time.Time) {
	h.mu.Lock()
	var due []Custom
	for _, c := range h.set.Custom {
		if c.On && now.Sub(c.Ran) >= time.Duration(c.Every)*time.Minute {
			due = append(due, c)
		}
	}
	h.mu.Unlock()
	for _, c := range due {
		h.runOne(c, now)
	}
}

func (h *Hub) runOne(c Custom, now time.Time) (found int, err error) {
	from := now.Add(-time.Duration(c.Back) * time.Minute)
	res, err := h.query(ruleTime, c.Query, from, 1000)
	h.mu.Lock()
	i := slices.IndexFunc(h.set.Custom, func(x Custom) bool { return x.ID == c.ID })
	if i < 0 {
		h.mu.Unlock()
		return 0, nil
	}
	x := &h.set.Custom[i]
	x.Ran, x.Error, h.dirty = now, "", true
	if err != nil {
		x.Error = err.Error()
		h.mu.Unlock()
		return 0, err
	}
	x.Found = res.Total
	h.mu.Unlock()
	if res.Total <= c.Over || res.Total == 0 {
		return res.Total, nil
	}
	hits := hitsOf(&c, res)
	// The rows may be the very ones an alert was already closed for. Then only
	// what happened after closing counts.
	later := map[time.Time]map[string]bool{}
	for _, hit := range hits {
		h.mu.Lock()
		closed := h.closedAt(c.ID, hit.dev, hit.Key)
		h.mu.Unlock()
		if closed.After(from) {
			again := later[closed]
			if again == nil {
				again = map[string]bool{}
				if r, err := h.query(ruleTime, c.Query, closed, 1000); err == nil && r.Total > c.Over {
					for _, y := range hitsOf(&c, r) {
						again[y.dev+"\x00"+y.Key] = true
					}
				}
				later[closed] = again
			}
			if !again[hit.dev+"\x00"+hit.Key] {
				continue
			}
		}
		h.mu.Lock()
		if r := h.rule(c.ID); r != nil {
			h.raiseFound(r, hit, now)
		}
		h.mu.Unlock()
	}
	return res.Total, nil
}

type found struct {
	Key, Title, dev, name string
	f                     Found
	at                    time.Time
}

func hitsOf(c *Custom, res *kql.Result) (out []found) {
	pc, tc := -1, -1
	for i, col := range res.Cols {
		if (col.Name == "Computer" || col.Name == "DeviceName") && pc < 0 {
			pc = i
		}
		if col.Type == "datetime" && tc < 0 {
			tc = i
		}
	}
	mark := func(rows [][]any) string {
		b, _ := json.Marshal(rows)
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:8])
	}
	when := func(rows [][]any) (t time.Time) {
		for _, r := range rows {
			if tc >= 0 {
				s, _ := r[tc].(string)
				if x, err := time.Parse(time.RFC3339Nano, s); err == nil && x.After(t) {
					t = x
				}
			}
		}
		return
	}
	if !c.Each {
		f := found{Key: "all", Title: c.Name, f: Found{Cols: res.Cols, Rows: res.Rows[:min(len(res.Rows), 25)], Mark: mark(res.Rows)}, at: when(res.Rows)}
		if pc >= 0 { // all from one device?
			f.name, _ = res.Rows[0][pc].(string)
			for _, r := range res.Rows {
				if r[pc] != res.Rows[0][pc] {
					f.name = ""
				}
			}
		}
		return []found{f}
	}
	seen := map[string]int{}
	for _, r := range res.Rows {
		var words []string // what makes this row itself: its texts, not its counts and times
		f := found{}
		for i, col := range res.Cols {
			if s, ok := r[i].(string); ok && s != "" && col.Type != "datetime" && col.Type != "timespan" {
				if i == pc {
					f.name = s
				} else if len(words) < 3 {
					words = append(words, clean(s, 80))
				}
			}
		}
		f.Key = clean(strings.Join(words, ", "), 200)
		k := f.name + "\x00" + f.Key
		if i, ok := seen[k]; ok {
			o := &out[i]
			if len(o.f.Rows) < 25 {
				o.f.Rows = append(o.f.Rows, r)
			}
			o.f.Mark, o.at = mark(o.f.Rows), when(o.f.Rows)
			continue
		}
		if f.Title = c.Name; f.Key != "" {
			f.Title += ": " + f.Key
		}
		rows := [][]any{r}
		f.f, f.at = Found{Cols: res.Cols, Rows: rows, Mark: mark(rows)}, when(rows)
		if seen[k] = len(out); len(out) >= 50 {
			break
		}
		out = append(out, f)
	}
	return
}

func (h *Hub) byName(name string) string {
	for id, d := range h.devs {
		if name != "" && strings.EqualFold(d.Name, name) {
			return id
		}
	}
	return ""
}

func (h *Hub) closedAt(rule, dev, key string) (t time.Time) {
	for _, a := range h.alerts {
		if a.Rule == rule && a.Key == key && a.Status == "closed" && a.Closed.After(t) {
			t = a.Closed
		}
	}
	return
}

func (h *Hub) raiseFound(r *Rule, f found, now time.Time) {
	dev := h.byName(f.name)
	if h.muted(r.ID, dev, f.Key) {
		return
	}
	at := f.at
	if at.IsZero() || at.After(now) {
		at = now
	}
	for _, a := range h.alerts {
		if a.Rule == r.ID && a.Dev == dev && a.Key == f.Key && a.Status == "open" {
			if a.Found == nil || a.Found.Mark != f.f.Mark {
				a.Count++
				a.Last, a.Found, h.dirty = at, &f.f, true
			}
			return
		}
	}
	a := &Alert{ID: newID(), Rule: r.ID, Dev: dev, Key: f.Key, Title: clean(f.Title, 200), Sev: r.Sev, Count: 1, First: at, Last: at, Status: "open", Events: []Event{}, Found: &f.f}
	h.alerts, h.dirty, h.open = append(h.alerts, a), true, nil
	h.after(a)
}

// ---- what happens by itself ----------------------------------------------------

// after runs for every new alert. The hub is locked.
func (h *Hub) after(a *Alert) {
	told := false
	h.reflex(a, 0)
	for i := range h.set.Autos {
		u := &h.set.Autos[i]
		if !u.On || a.Status != "open" || (u.Rule != "" && u.Rule != a.Rule) || a.Sev < u.Sev || (u.Dev != "" && u.Dev != a.Dev) || (u.Text != "" && !hasFold(a.Title, strings.ToLower(u.Text))) {
			continue
		}
		u.Runs++
		h.dirty = true
		switch u.Do {
		case "notify":
			if !told {
				told = true
				h.noteFor(a)
			}
		case "respond":
			if h.hand != nil {
				_ = h.hand(a, u.Value)
			}
		case "severity":
			if n := slices.Index(sevs, u.Value); n > 0 {
				a.Sev = n
			}
		case "block":
			n, _ := strconv.Atoi(u.Value)
			h.reflex(a, time.Duration(min(max(n, 1), 7*24*60))*time.Minute)
		case "close":
			a.Status, a.Reason, a.Closed, h.open = "closed", u.Value, time.Now(), nil
			a.Note = strings.TrimSpace(a.Note + "\nClosed by the automation \"" + u.Name + "\".")
		}
	}
	if !told && a.Status == "open" && h.set.Notify > 0 && a.Sev >= h.set.Notify {
		h.noteFor(a)
	}
	h.sendFor(a, 0, time.Now())
}

var sevs = []string{"", "low", "medium", "high", "critical"}

// ---- changing them -------------------------------------------------------------

// put adds x to a list, or replaces the one with the same number.
func put[T any](l []T, x T, id func(T) string, most int) ([]T, error) {
	for i := range l {
		if id(l[i]) == id(x) {
			l = slices.Clone(l)
			l[i] = x
			return l, nil
		}
	}
	if len(l) >= most {
		return l, fmt.Errorf("there are already %d: remove some first", most)
	}
	return append(slices.Clone(l), x), nil
}

func parse(s string, v any) error {
	if json.Unmarshal([]byte(s), v) != nil {
		return errors.New("bad request")
	}
	return nil
}

func named(s *string) error {
	if *s = clean(*s, 100); *s == "" {
		return errors.New("give it a name")
	}
	return nil
}

// tryQuery runs a search once, so a mistake shows before it is kept.
func (h *Hub) tryQuery(q string) error {
	if strings.TrimSpace(q) == "" {
		return errors.New("write a search first")
	}
	_, err := h.query(context.Background(), q, time.Now().Add(-time.Hour), 1)
	return err
}

// mine: may this person change or remove that search or dashboard? Everybody sees them all, but
// somebody else's is only for who may change rules. It gives whose it is; new ones are their own.
func (h *Hub) mine(what, id string, me Person) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	by, found := "", false
	for _, x := range h.set.Searches {
		if what == "search" && x.ID == id {
			by, found = x.By, true
		}
	}
	for _, x := range h.set.Boards {
		if what == "board" && x.ID == id {
			by, found = x.By, true
		}
	}
	if !found {
		return me.ID, nil
	}
	if by != me.ID && !me.can("rules") {
		return "", errors.New("somebody else made this. Make your own, or ask them or a senior analyst to change it")
	}
	return by, nil
}

func (h *Hub) SaveSearch(s Search) (string, error) {
	if err := named(&s.Name); err != nil {
		return "", err
	}
	if len(s.Query) > maxQuery || strings.TrimSpace(s.Query) == "" {
		return "", errors.New("write a search first")
	}
	if s.ID == "" {
		s.ID = newID()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	l, err := put(h.set.Searches, s, func(x Search) string { return x.ID }, 300)
	h.set.Searches, h.dirty = l, true
	return s.ID, err
}

func (h *Hub) SaveCustom(c Custom) (string, error) {
	if err := named(&c.Name); err != nil {
		return "", err
	}
	if c.Sev < 1 || c.Sev > 4 || c.Every < 1 || c.Every > 1440 || c.Back < 1 || c.Back > 14*1440 || c.Over < 0 || c.Over > 100000 {
		return "", errors.New("check the times: it can run every 1 minute to 24 hours, and look back up to 14 days")
	}
	if err := h.tryQuery(c.Query); err != nil {
		return "", err
	}
	c.What, c.Do, c.Attack = clean(c.What, 1000), clean(c.Do, 1000), clean(c.Attack, 60)
	h.mu.Lock()
	defer h.mu.Unlock()
	c.Ran, c.Found, c.Error = time.Time{}, 0, ""
	if c.ID == "" {
		c.ID = "my-" + newID()
	} else if !strings.HasPrefix(c.ID, "my-") {
		return "", errors.New("Watch's own rules can't be rewritten, only turned off")
	}
	l, err := put(h.set.Custom, c, func(x Custom) string { return x.ID }, 200)
	h.set.Custom, h.dirty = l, true
	return c.ID, err
}

func (h *Hub) SaveAuto(u Auto) (string, error) {
	if err := named(&u.Name); err != nil {
		return "", err
	}
	u.Text = clean(u.Text, 200)
	switch u.Do {
	case "notify":
		u.Value = ""
	case "respond":
	case "block":
		if n, err := strconv.Atoi(u.Value); err != nil || n < 1 || n > 7*24*60 {
			return "", errors.New("choose how long")
		}
	case "severity":
		if !slices.Contains(sevs[1:], u.Value) {
			return "", errors.New("choose how serious it should be")
		}
	case "close":
		if u.Value != "expected" && u.Value != "false alarm" {
			return "", errors.New("choose why it is closed")
		}
		if u.Rule == "" && u.Text == "" {
			return "", errors.New("closing every alert would hide real attacks: choose a rule, or a text the title must have")
		}
	default:
		return "", errors.New("choose what should happen")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if u.Rule != "" && h.rule(u.Rule) == nil {
		return "", errors.New("that rule is gone")
	}
	if u.ID == "" {
		u.ID = newID()
	}
	l, err := put(h.set.Autos, u, func(x Auto) string { return x.ID }, 100)
	h.set.Autos, h.dirty = l, true
	return u.ID, err
}

func (h *Hub) SaveBoard(b Board) (string, error) {
	if err := named(&b.Name); err != nil {
		return "", err
	}
	if len(b.Tiles) > 24 {
		return "", errors.New("a dashboard can have 24 tiles")
	}
	for i := range b.Tiles {
		t := &b.Tiles[i]
		if t.Title = clean(t.Title, 100); t.Title == "" || len(t.Query) > maxQuery || !slices.Contains([]string{"number", "table", "bar", "column", "line", "pie"}, t.Draw) {
			return "", errors.New("every tile needs a title, a search and a way to draw it")
		}
	}
	if b.ID == "" {
		b.ID = newID()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	l, err := put(h.set.Boards, b, func(x Board) string { return x.ID }, 30)
	h.set.Boards, h.dirty = l, true
	return b.ID, err
}

// Drop removes one of them.
func (h *Hub) Drop(what, id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dirty = true
	switch what {
	case "search":
		h.set.Searches = slices.DeleteFunc(slices.Clone(h.set.Searches), func(x Search) bool { return x.ID == id })
	case "custom":
		h.set.Custom = slices.DeleteFunc(slices.Clone(h.set.Custom), func(x Custom) bool { return x.ID == id })
		h.set.Autos = slices.DeleteFunc(slices.Clone(h.set.Autos), func(x Auto) bool { return x.Rule == id })
		h.set.Mutes = slices.DeleteFunc(slices.Clone(h.set.Mutes), func(x Mute) bool { return x.Rule == id })
	case "auto":
		h.set.Autos = slices.DeleteFunc(slices.Clone(h.set.Autos), func(x Auto) bool { return x.ID == id })
	case "board":
		h.set.Boards = slices.DeleteFunc(slices.Clone(h.set.Boards), func(x Board) bool { return x.ID == id })
	default:
		return errors.New("bad request")
	}
	return nil
}

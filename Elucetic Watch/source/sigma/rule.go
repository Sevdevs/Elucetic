package sigma

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Levels, as Watch counts them.
const (
	Low = iota + 1
	Medium
	High
	Critical
)

type Rule struct {
	ID, Title, What string
	Author          string
	Status          string
	Attack          string // the first MITRE ATT&CK technique
	Level           int
	Refs            []string
	False           []string // when it is probably nothing
	Log             string   // which log it needs, see logs.go
	Src             Source
	IDs             []string // the Windows events it is about, if it says so

	cond node
	sel  []node
}

// Source is the rule's "logsource": which log it is about.
type Source struct{ Product, Category, Service string }

// Three answers: a field this log doesn't have gives "don't know", and an exception
// that can't be checked must not turn into an alarm.
type answer int8

const (
	no answer = iota
	unknown
	yes
)

func is(b bool) answer {
	if b {
		return yes
	}
	return no
}

type node func(e *Event) answer

// Event is what the rules look at. Fields have the names Windows (or Sysmon) gives them.
type Event struct {
	Log    string            // see Logs
	Fields map[string]string // as they came
	Text   string            // for rules that only look for words

	low    map[string]string // small letters, both the names and the values
	allLow string
}

func (e *Event) get(name string) (v string, ok bool) {
	v, ok = e.Fields[name]
	return
}

func (e *Event) lower(name string) (v string, ok bool) {
	if v, ok = e.low[name]; ok {
		return
	}
	if v, ok = e.Fields[name]; ok {
		if e.low == nil {
			e.low = map[string]string{}
		}
		v = strings.ToLower(v)
		e.low[name] = v
	}
	return
}

func (e *Event) words() string {
	if e.allLow == "" {
		var b strings.Builder
		b.WriteString(strings.ToLower(e.Text))
		for _, v := range e.Fields {
			b.WriteByte('\n')
			b.WriteString(strings.ToLower(v))
		}
		e.allLow = b.String() + " "
	}
	return e.allLow
}

// Match says whether the rule is about this event.
func (r *Rule) Match(e *Event) bool { return r.Log == e.Log && r.cond(e) == yes }

// Skip is why a rule can't be used here. It isn't a mistake in the rule.
type Skip struct{ Why string }

func (s Skip) Error() string { return s.Why }

func skip(f string, a ...any) { panic(Skip{fmt.Sprintf(f, a...)}) }

type wrong struct{ error }

func fail(f string, a ...any) { panic(wrong{fmt.Errorf(f, a...)}) }

// Read reads a file with one or more rules.
func Read(text string) ([]map[string]any, error) {
	docs, err := readYAML(text)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, d := range docs {
		m, ok := d.(map[string]any)
		if !ok {
			return nil, errors.New("this isn't a Sigma rule")
		}
		if m["action"] != nil {
			return nil, errors.New("rules with \"action\" are an old form: split them into separate rules")
		}
		out = append(out, m)
	}
	return out, nil
}

func text(m map[string]any, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }

func texts(v any) (out []string) {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return
}

var (
	reID     = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	reAttack = regexp.MustCompile(`^attack\.(t\d{4}(?:\.\d{3})?)$`)
)

// Compile makes a rule ready to use. The error is a Skip when it is about
// something Watch doesn't have, and anything else when the rule is wrong.
func Compile(m map[string]any) (r *Rule, err error) {
	defer func() {
		switch x := recover().(type) {
		case nil:
		case Skip:
			r, err = nil, x
		case wrong:
			r, err = nil, x.error
		default:
			panic(x)
		}
	}()
	r = &Rule{ID: strings.ToLower(text(m, "id")), Title: text(m, "title"), What: text(m, "description"), Author: text(m, "author"), Status: text(m, "status"),
		Refs: texts(m["references"]), False: texts(m["falsepositives"])}
	if r.Title == "" {
		fail("the rule has no title")
	}
	if !reID.MatchString(r.ID) {
		fail("the rule has no id, such as 5af54681-df95-4c26-854f-2565e13cfab0")
	}
	if m["correlation"] != nil {
		skip("it counts other rules")
	}
	r.Level = map[string]int{"informational": Low, "low": Low, "medium": Medium, "high": High, "critical": Critical}[text(m, "level")]
	if r.Level == 0 {
		r.Level = Medium
	}
	for _, t := range texts(m["tags"]) {
		if x := reAttack.FindStringSubmatch(t); x != nil {
			r.Attack = strings.ToUpper(x[1])
			break
		}
	}
	ls, _ := m["logsource"].(map[string]any)
	r.Src = Source{text(ls, "product"), text(ls, "category"), text(ls, "service")}
	w, ok := where(r.Src)
	if !ok {
		skip("Watch doesn't have this log")
	}
	r.Log = w.log
	d, _ := m["detection"].(map[string]any)
	if d["timeframe"] != nil {
		skip("it counts over time")
	}
	c := compiler{r: r, at: map[string]int{}}
	names := []string{}
	for k := range d {
		if k != "condition" {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		c.at[k] = len(r.sel)
		r.sel = append(r.sel, c.search(d[k], 0))
	}
	conds := texts(d["condition"])
	if len(conds) == 0 {
		fail("the rule has no condition")
	}
	var any []node
	for _, s := range conds {
		any = append(any, c.condition(s))
	}
	r.cond = either(any)
	if w.ids != nil { // the category stands for certain events of the log
		inner := r.cond
		r.cond = func(e *Event) answer {
			if !w.ids[e.Fields["EventID"]] {
				return no
			}
			return inner(e)
		}
	}
	return r, nil
}

func either(ns []node) node {
	if len(ns) == 1 {
		return ns[0]
	}
	return func(e *Event) answer {
		best := no
		for _, n := range ns {
			if best = max(best, n(e)); best == yes {
				break
			}
		}
		return best
	}
}

func every(ns []node) node {
	if len(ns) == 1 {
		return ns[0]
	}
	return func(e *Event) answer {
		worst := yes
		for _, n := range ns {
			if worst = min(worst, n(e)); worst == no {
				break
			}
		}
		return worst
	}
}

func not(n node) node { return func(e *Event) answer { return yes - n(e) } }

type compiler struct {
	r  *Rule
	at map[string]int
}

// ---- the condition: "selection and not 1 of filter_*" ------------------------------

var reWord = regexp.MustCompile(`\(|\)|\||[^\s()|]+`)

func (c *compiler) condition(s string) node {
	w := reWord.FindAllString(s, -1)
	i, deep := 0, 0
	peek := func() string {
		if i < len(w) {
			return strings.ToLower(w[i])
		}
		return ""
	}
	var or func() node
	one := func() node {
		if deep++; deep > 200 {
			fail("the condition is too deep")
		}
		defer func() { deep-- }()
		t := peek()
		i++
		switch {
		case t == "(":
			n := or()
			if peek() != ")" {
				fail("a bracket in the condition isn't closed")
			}
			i++
			return n
		case (t == "1" || t == "all" || t == "any") && peek() == "of":
			i++
			p := ""
			if i < len(w) {
				p = w[i]
			}
			i++
			var ns []node
			for name, at := range c.at {
				if p == "them" && !strings.HasPrefix(name, "_") || p != "them" && glob(strings.Split(p, "*"), name) {
					ns = append(ns, c.r.sel[at])
				}
			}
			if len(ns) == 0 {
				fail("the condition asks for %q, which isn't in the rule", p)
			}
			if t == "all" {
				return every(ns)
			}
			return either(ns)
		case t == "" || t == "and" || t == "or" || t == ")" || t == "of":
			fail("the condition %q isn't complete", s)
		case t == "|":
			skip("it counts over time")
		}
		at, ok := c.at[w[i-1]]
		if !ok {
			fail("the condition asks for %q, which isn't in the rule", w[i-1])
		}
		return c.r.sel[at]
	}
	var no func() node
	no = func() node {
		if peek() == "not" {
			i++
			return not(one2(no, &deep))
		}
		return one()
	}
	and := func() node {
		ns := []node{no()}
		for peek() == "and" {
			i++
			ns = append(ns, no())
		}
		return every(ns)
	}
	or = func() node {
		ns := []node{and()}
		for peek() == "or" {
			i++
			ns = append(ns, and())
		}
		return either(ns)
	}
	n := or()
	if peek() == "|" {
		skip("it counts over time")
	}
	if i < len(w) {
		fail("the condition %q has something extra: %s", s, w[i])
	}
	return n
}

func one2(f func() node, deep *int) node {
	if *deep++; *deep > 200 {
		fail("the condition is too deep")
	}
	defer func() { *deep-- }()
	return f()
}

// ---- the searches -------------------------------------------------------------------

func (c *compiler) search(v any, deep int) node {
	if deep > 5 {
		fail("the rule is too deep")
	}
	switch v := v.(type) {
	case map[string]any:
		if len(v) == 0 {
			fail("a part of the rule is empty")
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { // the quick ones first
			if a, b := keys[i] == "EventID", keys[j] == "EventID"; a != b {
				return a
			}
			return keys[i] < keys[j]
		})
		var ns []node
		for _, k := range keys {
			ns = append(ns, c.field(k, v[k]))
		}
		return every(ns)
	case []any:
		if len(v) == 0 {
			fail("a part of the rule is empty")
		}
		var ns []node
		for _, x := range v {
			ns = append(ns, c.search(x, deep+1))
		}
		return either(ns)
	case string:
		return words(v)
	}
	fail("a part of the rule is empty")
	return nil
}

func words(s string) node {
	p := parts(strings.ToLower(s))
	if p[0] != "" {
		p = append([]string{""}, p...)
	}
	if p[len(p)-1] != "" {
		p = append(p, "")
	}
	m := pattern(p)
	return func(e *Event) answer { return is(m(e.words())) }
}

func (c *compiler) field(k string, v any) node {
	mods := strings.Split(k, "|")
	name := mods[0]
	if strings.HasPrefix(c.r.Log, Cloud) {
		name = strings.ToLower(name)
	}
	mods = mods[1:]
	vals, isList := v.([]any)
	if !isList {
		vals = []any{v}
	}
	if k == "EventID" {
		c.r.IDs = append(c.r.IDs, texts(v)...)
	}
	if len(vals) == 0 {
		fail("%s has no values", k)
	}
	all := slices.Contains(mods, "all")
	var ns []node
	if name == "" { // '|all': words that must all be there, anywhere
		for _, x := range vals {
			w, ok := x.(string)
			if !ok || len(mods) != 1 || !all {
				skip("it searches everywhere in a way Watch doesn't know")
			}
			ns = append(ns, words(w))
		}
		return every(ns)
	}
	for _, x := range vals {
		s, isText := x.(string)
		if x != nil && !isText {
			fail("%s has a value that isn't text", k)
		}
		ns = append(ns, one(name, mods, s, x == nil))
	}
	if all {
		return every(ns)
	}
	return either(ns)
}

// dashes: what Windows programs take for the "-" of an option.
var (
	dashes  = []string{"-", "/", "–", "—", "―"}
	reDash  = regexp.MustCompile(`(^|\s)[-/–—―]`)
	reFlags = map[string]string{"i": "(?i)", "m": "(?m)", "s": "(?s)"}
)

func one(name string, mods []string, s string, null bool) node {
	if null {
		return func(e *Event) answer { v, _ := e.get(name); return is(v == "") }
	}
	forms := []string{s} // the ways the value may be written
	raw := false         // no wildcards any more
	front, back, cased, kind := false, false, false, ""
	flags := ""
	for _, m := range mods {
		switch m {
		case "all":
		case "contains":
			front, back = true, true
		case "startswith":
			back = true
		case "endswith":
			front = true
		case "cased":
			cased = true
		case "windash":
			var out []string
			for _, f := range forms {
				for _, d := range dashes {
					out = append(out, reDash.ReplaceAllString(f, "${1}"+d))
				}
			}
			slices.Sort(out)
			forms = slices.Compact(out)
		case "wide", "utf16le", "utf16be", "utf16":
			for i, f := range forms {
				var b []byte
				for _, u := range utf16.Encode([]rune(f)) {
					if m == "utf16be" {
						b = append(b, byte(u>>8), byte(u))
					} else {
						b = append(b, byte(u), byte(u>>8))
					}
				}
				forms[i] = string(b)
			}
			raw = true
		case "base64":
			for i, f := range forms {
				forms[i] = base64.StdEncoding.EncodeToString([]byte(f))
			}
			raw, cased = true, true
		case "base64offset": // where the text can start inside a longer one
			var out []string
			for _, f := range forms {
				for i, cut := range []int{0, 2, 3} {
					x := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + f))
					end := len(x) - []int{0, 3, 2}[(len(f)+i)%3]
					if cut < end {
						out = append(out, x[cut:end])
					}
				}
			}
			forms, raw, cased = out, true, true
		case "re", "cidr", "exists", "fieldref", "gt", "gte", "lt", "lte", "neq":
			kind = m
		case "i", "m", "s":
			flags += reFlags[m]
		case "expand":
			skip("it needs a list of your own names")
		default:
			skip("it uses %q", m)
		}
	}
	switch kind {
	case "re":
		re, err := regexp.Compile(flags + s)
		if err != nil {
			skip("it uses a search pattern that Watch can't run safely")
		}
		return func(e *Event) answer {
			v, ok := e.get(name)
			if !ok {
				return unknown
			}
			return is(re.MatchString(v))
		}
	case "cidr":
		p, err := netip.ParsePrefix(s)
		if err != nil {
			fail("%q isn't a network", s)
		}
		p = p.Masked()
		return func(e *Event) answer {
			v, ok := e.get(name)
			if !ok {
				return unknown
			}
			a, err := netip.ParseAddr(v)
			return is(err == nil && p.Contains(a.Unmap()))
		}
	case "exists":
		want := strings.EqualFold(s, "true") || strings.EqualFold(s, "yes")
		return func(e *Event) answer { _, ok := e.get(name); return is(ok == want) }
	case "fieldref":
		return func(e *Event) answer {
			a, ok1 := e.lower(name)
			b, ok2 := e.lower(s)
			switch {
			case !ok1 || !ok2:
				return unknown
			case front && back:
				return is(strings.Contains(a, b))
			case front:
				return is(strings.HasSuffix(a, b))
			case back:
				return is(strings.HasPrefix(a, b))
			}
			return is(a == b)
		}
	case "gt", "gte", "lt", "lte":
		n, err := strconv.ParseFloat(s, 64)
		if err != nil {
			fail("%q isn't a number", s)
		}
		return func(e *Event) answer {
			v, ok := e.get(name)
			if !ok {
				return unknown
			}
			x, err := strconv.ParseFloat(v, 64)
			return is(err == nil && (kind == "gt" && x > n || kind == "gte" && x >= n || kind == "lt" && x < n || kind == "lte" && x <= n))
		}
	}
	if s == "" && !front && !back {
		return func(e *Event) answer { v, _ := e.get(name); return is(v == "") }
	}
	var ms []func(string) bool
	for _, f := range forms {
		if !cased {
			f = strings.ToLower(f)
		}
		p := []string{f}
		if !raw {
			p = parts(f)
		}
		if front && p[0] != "" {
			p = append([]string{""}, p...)
		}
		if back && p[len(p)-1] != "" {
			p = append(p, "")
		}
		ms = append(ms, pattern(p))
	}
	get := (*Event).lower
	if cased {
		get = (*Event).get
	}
	ne := kind == "neq"
	return func(e *Event) answer {
		v, ok := get(e, name)
		if !ok {
			return unknown
		}
		for _, m := range ms {
			if m(v) {
				return is(!ne)
			}
		}
		return is(ne)
	}
}

// anyChar stands for "?" inside a part.
const anyChar = '\x00'

// parts cuts a value at its "*". A backslash before * ? or \ makes them ordinary.
func parts(s string) []string {
	out, b := []string{}, strings.Builder{}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && strings.IndexByte(`*?\`, s[i+1]) >= 0:
			i++
			b.WriteByte(s[i])
		case c == '*':
			out = append(out, b.String())
			b.Reset()
		case c == '?':
			b.WriteByte(anyChar)
		default:
			b.WriteByte(c)
		}
	}
	return append(out, b.String())
}

func pattern(p []string) func(string) bool {
	p = slices.Clone(p)
	odd := slices.ContainsFunc(p, func(s string) bool { return strings.IndexByte(s, anyChar) >= 0 })
	switch {
	case odd || len(p) > 3 || len(p) == 3 && (p[0] != "" || p[2] != ""):
		return func(s string) bool { return glob(p, s) }
	case len(p) == 1:
		return func(s string) bool { return s == p[0] }
	case len(p) == 2 && p[0] == "":
		return func(s string) bool { return strings.HasSuffix(s, p[1]) }
	case len(p) == 2 && p[1] == "":
		return func(s string) bool { return strings.HasPrefix(s, p[0]) }
	case len(p) == 3:
		return func(s string) bool { return strings.Contains(s, p[1]) }
	}
	return func(s string) bool { return glob(p, s) }
}

// at says how long the piece is that p matches at the start of s, or -1.
func at(p, s string) int {
	i := 0
	for j := 0; j < len(p); j++ {
		if i >= len(s) {
			return -1
		}
		if p[j] == anyChar { // one character, which may be several bytes
			for i++; i < len(s) && s[i]&0xc0 == 0x80; i++ {
			}
			continue
		}
		if s[i] != p[j] {
			return -1
		}
		i++
	}
	return i
}

func find(p, s string) (from, to int) {
	if strings.IndexByte(p, anyChar) < 0 {
		if i := strings.Index(s, p); i >= 0 {
			return i, i + len(p)
		}
		return -1, -1
	}
	for i := 0; i <= len(s); i++ {
		if n := at(p, s[i:]); n >= 0 {
			return i, i + n
		}
	}
	return -1, -1
}

// glob: does s consist of these parts, with anything between them?
func glob(p []string, s string) bool {
	n := at(p[0], s)
	if n < 0 {
		return false
	}
	if len(p) == 1 {
		return n == len(s)
	}
	s = s[n:]
	for _, x := range p[1 : len(p)-1] {
		_, to := find(x, s)
		if to < 0 {
			return false
		}
		s = s[to:]
	}
	last := p[len(p)-1]
	if strings.IndexByte(last, anyChar) < 0 {
		return strings.HasSuffix(s, last)
	}
	for i := 0; i <= len(s); i++ {
		if at(last, s[i:]) == len(s)-i {
			return true
		}
	}
	return false
}

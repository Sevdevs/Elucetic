// Package sigma reads Sigma rules, the open format most detection rules are shared
// in, and checks Windows, Linux and Cisco events with them.
package sigma

// A reader for the part of YAML that Sigma rules use: maps, lists, quoted and plain
// text, and blocks of text. Anchors, tags and other rarities are refused, not guessed.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type yline struct {
	n, indent int
	text      string // without the indent
}

type yaml struct {
	lines []yline
	i     int
	deep  int
}

type yamlError struct{ msg string }

func (e yamlError) Error() string { return e.msg }

func bad(n int, f string, a ...any) {
	panic(yamlError{fmt.Sprintf("line %d: ", n) + fmt.Sprintf(f, a...)})
}

// Plain is a value written without quotes: true, 4625 and null mean themselves.
var (
	reNull = regexp.MustCompile(`^(?:~|null|Null|NULL|)$`)
	reKey  = regexp.MustCompile(`^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^\s#'"\[\]{},&*!|>%@-][^#]*?|-[^\s#][^#]*?))\s*:(?:\s+(.*))?$`)
)

// readYAML gives the documents in a text. Values are map[string]any, []any, string or nil.
func readYAML(s string) (docs []any, err error) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(yamlError)
			if !ok {
				panic(r)
			}
			docs, err = nil, e
		}
	}()
	s = strings.TrimPrefix(strings.ReplaceAll(s, "\r\n", "\n"), "\ufeff")
	y := &yaml{}
	flush := func() {
		y.i = 0
		if y.skip(); y.i < len(y.lines) {
			v := y.block(y.lines[y.i].indent)
			if y.skip(); y.i < len(y.lines) {
				bad(y.lines[y.i].n, "this line is indented differently from what is around it")
			}
			docs = append(docs, v)
		}
		y.lines = nil
	}
	for n, l := range strings.Split(s, "\n") {
		if l == "---" || strings.HasPrefix(l, "--- ") {
			flush()
			continue
		}
		t := strings.TrimLeft(l, " ")
		if strings.HasPrefix(t, "\t") && strings.TrimSpace(t) != "" {
			bad(n+1, "use spaces, not tabs, at the start")
		}
		y.lines = append(y.lines, yline{n + 1, len(l) - len(t), strings.TrimRight(t, " \t")})
	}
	flush()
	return docs, nil
}

func (y *yaml) skip() {
	for y.i < len(y.lines) && (y.lines[y.i].text == "" || y.lines[y.i].text[0] == '#') {
		y.i++
	}
}

func (y *yaml) block(indent int) any {
	if y.deep++; y.deep > 30 {
		bad(y.lines[y.i].n, "too deep")
	}
	defer func() { y.deep-- }()
	l := y.lines[y.i]
	if l.text == "-" || strings.HasPrefix(l.text, "- ") {
		out := []any{}
		for y.skip(); y.i < len(y.lines); y.skip() {
			l := &y.lines[y.i]
			if l.indent != indent || !(l.text == "-" || strings.HasPrefix(l.text, "- ")) {
				break
			}
			rest := strings.TrimLeft(l.text[1:], " ")
			if rest == "" || rest[0] == '#' {
				y.i++
				out = append(out, y.under(indent))
				continue
			}
			if reKey.MatchString(comment(rest)) || rest == "-" || strings.HasPrefix(rest, "- ") { // a map or list that starts on this line
				l.indent += len(l.text) - len(rest)
				l.text = rest
				out = append(out, y.block(l.indent))
				continue
			}
			out = append(out, y.value(rest, indent))
		}
		return out
	}
	if !reKey.MatchString(comment(l.text)) {
		return y.value(l.text, indent-1)
	}
	out := map[string]any{}
	for y.skip(); y.i < len(y.lines); y.skip() {
		l := y.lines[y.i]
		if l.indent != indent {
			break
		}
		m := reKey.FindStringSubmatch(comment(l.text))
		if m == nil {
			bad(l.n, "expected \"name: value\"")
		}
		k := m[3]
		if l.text[0] == '"' {
			k = unescape(m[1], l.n)
		} else if l.text[0] == '\'' {
			k = strings.ReplaceAll(m[2], "''", "'")
		}
		if _, twice := out[k]; twice {
			bad(l.n, "%q is there twice", k)
		}
		if m[4] == "" {
			y.i++
			out[k] = y.under(indent)
			// A list may stand at the same indent as its name.
			if y.skip(); out[k] == nil && y.i < len(y.lines) && y.lines[y.i].indent == indent && strings.HasPrefix(y.lines[y.i].text, "-") {
				out[k] = y.block(indent)
			}
			continue
		}
		out[k] = y.value(m[4], indent)
	}
	return out
}

// under reads what is indented more than its parent, if anything.
func (y *yaml) under(indent int) any {
	if y.skip(); y.i < len(y.lines) && y.lines[y.i].indent > indent {
		return y.block(y.lines[y.i].indent)
	}
	return nil
}

var reStart = regexp.MustCompile(`^(?:- +)*(?:(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s'"\[{#][^#]*?)\s*:\s+)?`)

// comment cuts " # ..." off, outside quotes. Quotes only count when the value starts
// with one, or with a bracket: in plain text they are just characters.
func comment(s string) string {
	from := len(reStart.FindString(s))
	quotes := from < len(s) && strings.IndexByte(`"'[{`, s[from]) >= 0
	q := byte(0)
	for i := from; i < len(s); i++ {
		c := s[i]
		switch {
		case q == '"' && c == '\\':
			i++
		case q != 0:
			if c == q {
				q = 0
			}
		case quotes && (c == '"' || c == '\''):
			q = c
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(s[:i], " ")
		}
	}
	return s
}

// value reads the value that starts on the current line and may go on below.
func (y *yaml) value(s string, indent int) any {
	n := y.lines[y.i].n
	switch s[0] {
	case '|', '>':
		return y.text(comment(s), indent)
	case '"', '\'':
		for {
			if v, rest, ok := quoted(s, n); ok {
				if rest = strings.TrimSpace(rest); rest != "" && rest[0] != '#' {
					bad(n, "there is text after the closing quote")
				}
				y.i++
				return v
			}
			s = y.more(s, n)
		}
	case '[', '{':
		for {
			if v, rest, ok := y.flow(s, n, 0); ok {
				if rest = strings.TrimSpace(rest); rest != "" && rest[0] != '#' {
					bad(n, "there is text after the closing bracket")
				}
				y.i++
				return v
			}
			s = y.more(comment(s), n)
		}
	case '&', '*', '!', '%', '@', '`':
		bad(n, "a value can't start with %c: put it in quotes", s[0])
	}
	s = comment(s)
	y.i++
	for { // plain text may go on, indented
		j := y.i
		gap := 0
		for j < len(y.lines) && y.lines[j].text == "" {
			j++
			gap++
		}
		if j == len(y.lines) || y.lines[j].indent <= indent || y.lines[j].text[0] == '#' {
			break
		}
		t := comment(y.lines[j].text)
		if reKey.MatchString(t) {
			bad(y.lines[j].n, "this line is indented differently from what is around it")
		}
		if gap > 0 {
			s += strings.Repeat("\n", gap) + t
		} else {
			s += " " + t
		}
		y.i = j + 1
	}
	if reNull.MatchString(s) {
		return nil
	}
	return s
}

// more adds the next line to something in quotes or brackets.
func (y *yaml) more(s string, n int) string {
	if y.i++; y.i >= len(y.lines) {
		bad(n, "a quote or bracket isn't closed")
	}
	if len(s) > 1<<20 {
		bad(n, "too long")
	}
	t := y.lines[y.i].text
	if t == "" {
		return s + "\n"
	}
	if strings.HasSuffix(s, "\n") {
		return s + t
	}
	return s + " " + t
}

func (y *yaml) text(head string, indent int) string {
	keep := strings.Contains(head, "+")
	strip := strings.Contains(head, "-")
	if strings.Trim(head[1:], "+-") != "" {
		bad(y.lines[y.i].n, "this kind of text block isn't supported")
	}
	y.i++
	var ls []string
	in := -1
	for ; y.i < len(y.lines); y.i++ {
		l := y.lines[y.i]
		if l.text == "" {
			ls = append(ls, "")
			continue
		}
		if in < 0 {
			in = l.indent
		}
		if l.indent <= indent {
			break
		}
		if l.indent < in {
			bad(l.n, "this line is indented less than the text it belongs to")
		}
		ls = append(ls, strings.Repeat(" ", l.indent-in)+l.text)
	}
	tail := 0
	for len(ls) > 0 && ls[len(ls)-1] == "" {
		ls = ls[:len(ls)-1]
		tail++
	}
	out := ""
	if head[0] == '|' {
		out = strings.Join(ls, "\n")
	} else {
		for i, l := range ls {
			switch {
			case i == 0:
			case l == "":
				out += "\n"
				continue
			case ls[i-1] == "":
			case l[0] == ' ' || ls[i-1][0] == ' ':
				out += "\n"
			default:
				out += " "
			}
			out += l
		}
	}
	switch {
	case strip || out == "":
	case keep:
		out += strings.Repeat("\n", tail+1)
	default:
		out += "\n"
	}
	return out
}

// quoted reads the quoted text s starts with. ok is false when it isn't closed.
func quoted(s string, n int) (v, rest string, ok bool) {
	if s[0] == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return strings.ReplaceAll(s[1:i], "''", "'"), s[i+1:], true
			}
		}
		return
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
		} else if s[i] == '"' {
			return unescape(s[1:i], n), s[i+1:], true
		}
	}
	return
}

func unescape(s string, n int) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i++; i == len(s) {
			bad(n, "a backslash at the end")
		}
		size := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i]]
		if size > 0 {
			if i+size >= len(s) {
				bad(n, "an unfinished \\%c", s[i])
			}
			r, err := strconv.ParseUint(s[i+1:i+1+size], 16, 32)
			if err != nil {
				bad(n, "a wrong \\%c", s[i])
			}
			b.WriteRune(rune(r))
			i += size
			continue
		}
		c, ok := map[byte]string{'0': "\x00", 'a': "\a", 'b': "\b", 't': "\t", 'n': "\n", 'v': "\v", 'f': "\f", 'r': "\r", 'e': "\x1b", '"': `"`, '/': "/", '\\': `\`, ' ': " "}[s[i]]
		if !ok {
			bad(n, "\\%c means nothing between \" \": use ' ' instead", s[i])
		}
		b.WriteString(c)
	}
	return b.String()
}

// flow reads [a, b] and {a: b}.
func (y *yaml) flow(s string, n, deep int) (v any, rest string, ok bool) {
	if deep > 10 {
		bad(n, "too deep")
	}
	closing := byte(']')
	list, m := []any{}, map[string]any{}
	if s[0] == '{' {
		closing = '}'
	}
	done := func(rest string) (any, string, bool) {
		if closing == ']' {
			return list, rest, true
		}
		return m, rest, true
	}
	s = s[1:]
	one := func(ends string) (v any, plain, ok bool) {
		if s = strings.TrimLeft(s, " \n"); s == "" {
			return nil, false, false
		}
		switch s[0] {
		case '[', '{':
			v, s, ok = y.flow(s, n, deep+1)
			return v, false, ok
		case '"', '\'':
			v, s, ok = quoted(s, n)
			return v, false, ok
		}
		i := strings.IndexAny(s, ends)
		if i < 0 {
			return nil, true, false
		}
		t := strings.TrimSpace(s[:i])
		s = s[i:]
		if reNull.MatchString(t) {
			return nil, true, true
		}
		return t, true, true
	}
	for {
		if s = strings.TrimLeft(s, " \n"); s == "" {
			return nil, "", false
		}
		if s[0] == closing {
			return done(s[1:])
		}
		var x any
		if closing == ']' {
			if x, _, ok = one(",]"); !ok {
				return nil, "", false
			}
			list = append(list, x)
		} else {
			if x, _, ok = one(":}"); !ok {
				return nil, "", false
			}
			k, isText := x.(string)
			if s = strings.TrimLeft(s, " "); s == "" {
				return nil, "", false
			}
			if !isText || s[0] != ':' {
				bad(n, "expected {name: value}")
			}
			s = s[1:]
			if x, _, ok = one(",}"); !ok {
				return nil, "", false
			}
			m[k] = x
		}
		if s = strings.TrimLeft(s, " \n"); s == "" {
			return nil, "", false
		}
		if s[0] == ',' {
			s = s[1:]
		} else if s[0] != closing {
			bad(n, "expected a comma")
		}
	}
}

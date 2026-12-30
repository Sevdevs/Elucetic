// Package kql runs searches written in KQL, the Kusto Query Language that
// Microsoft Sentinel and other tools use, over tables it is given. It covers the
// parts used in everyday security work, not the whole language, and says so
// plainly when something isn't there.
package kql

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Error is a mistake in a query, with the place it was noticed.
type Error struct {
	Msg       string `json:"message"`
	Line, Col int
}

func (e *Error) Error() string { return fmt.Sprintf("Line %d, column %d: %s", e.Line, e.Col, e.Msg) }

type kind int

const (
	tEOF kind = iota
	tIdent
	tNumber
	tString
	tSpan // 5m, 1.5h
	tOp
)

type token struct {
	k   kind
	s   string // text; for strings the value
	at  int
	val any
	sp  bool // white space before it
}

type parser struct {
	src  string
	toks []token
	i    int
	deep int
}

func (p *parser) errAt(at int, f string, a ...any) *Error {
	at = min(at, len(p.src))
	line := 1 + strings.Count(p.src[:at], "\n")
	col := 1 + utf8.RuneCountInString(p.src[strings.LastIndexByte(p.src[:at], '\n')+1:at])
	return &Error{fmt.Sprintf(f, a...), line, col}
}

var spans = map[string]time.Duration{"d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour, "h": time.Hour, "hr": time.Hour, "hrs": time.Hour, "hour": time.Hour, "hours": time.Hour,
	"m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute, "s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second,
	"ms": time.Millisecond, "milli": time.Millisecond, "millis": time.Millisecond, "microsecond": time.Microsecond, "tick": 100 * time.Nanosecond}

func (p *parser) lex() *Error {
	s, i, space := p.src, 0, false
	add := func(k kind, from, to int, text string, v any) {
		p.toks = append(p.toks, token{k, text, from, v, space})
		i, space = to, false
	}
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
			space = true
		case strings.HasPrefix(s[i:], "//"):
			for i < len(s) && s[i] != '\n' {
				i++
			}
			space = true
		case c == '"' || c == '\'' || ((c == '@' || c == 'h' || c == 'H') && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\'')) || (strings.HasPrefix(s[i:], "h@") && i+2 < len(s) && (s[i+2] == '"' || s[i+2] == '\'')):
			from, raw := i, false
			for s[i] != '"' && s[i] != '\'' {
				raw = raw || s[i] == '@'
				i++
			}
			q := s[i]
			i++
			var b strings.Builder
			done := false
			for i < len(s) {
				if s[i] == q {
					if raw && i+1 < len(s) && s[i+1] == q {
						b.WriteByte(q)
						i += 2
						continue
					}
					done = true
					i++
					break
				}
				if s[i] == '\n' {
					break
				}
				if s[i] == '\\' && !raw && i+1 < len(s) {
					i++
					switch s[i] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case '\\', '"', '\'':
						b.WriteByte(s[i])
					default:
						return p.errAt(i-1, `\%c doesn't mean anything in a text. For a plain backslash write \\, or put @ in front of the text: @"C:\Users"`, s[i])
					}
					i++
					continue
				}
				b.WriteByte(s[i])
				i++
			}
			if !done {
				return p.errAt(from, "this text has no closing %c", q)
			}
			add(tString, from, i, b.String(), nil)
		case c >= '0' && c <= '9':
			from := i
			if strings.HasPrefix(s[i:], "0x") {
				i += 2
				for i < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[i]) >= 0 {
					i++
				}
				n, err := strconv.ParseInt(s[from+2:i], 16, 64)
				if err != nil {
					return p.errAt(from, "%s is not a number", s[from:i])
				}
				add(tNumber, from, i, s[from:i], n)
				break
			}
			dot := false
			for i < len(s) && (s[i] >= '0' && s[i] <= '9' || (s[i] == '.' && !dot && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9')) {
				dot = dot || s[i] == '.'
				i++
			}
			num, u := s[from:i], i
			for u < len(s) && (s[u] >= 'a' && s[u] <= 'z' || s[u] >= 'A' && s[u] <= 'Z') {
				u++
			}
			if u > i {
				d, ok := spans[s[i:u]]
				if !ok {
					return p.errAt(from, "%s isn't a length of time. Use d, h, m or s: 7d, 24h, 30m", s[from:u])
				}
				f, _ := strconv.ParseFloat(num, 64)
				add(tSpan, from, u, s[from:u], time.Duration(f*float64(d)))
				break
			}
			if dot {
				f, _ := strconv.ParseFloat(num, 64)
				add(tNumber, from, i, num, f)
				break
			}
			n, err := strconv.ParseInt(num, 10, 64)
			if err != nil {
				return p.errAt(from, "%s is too large", num)
			}
			add(tNumber, from, i, num, n)
		default:
			r, w := utf8.DecodeRuneInString(s[i:])
			if r == '_' || r == '$' || unicode.IsLetter(r) {
				from := i
				for i < len(s) {
					r, w = utf8.DecodeRuneInString(s[i:])
					if r != '_' && r != '$' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
						break
					}
					i += w
				}
				add(tIdent, from, i, s[from:i], nil)
				break
			}
			op := ""
			for _, o := range []string{"!in~", "in~", "!=", "!~", "==", "=~", "<=", ">=", "<>", "..", "=>", "|", "(", ")", "[", "]", "{", "}", ",", ";", ":", ".", "=", "<", ">", "+", "-", "*", "/", "%", "!", "~"} {
				if strings.HasPrefix(s[i:], o) {
					op = o
					break
				}
			}
			if op == "" {
				if r == '“' || r == '”' || r == '‘' || r == '’' {
					return p.errAt(i, `these are curly quotes. Use straight ones: "`)
				}
				return p.errAt(i, "%q can't be used here", string(r))
			}
			add(tOp, i, i+len(op), op, nil)
			// What is inside datetime(2026-12-27T10:00:00Z) isn't a sum: take it as it is.
			if n := len(p.toks); op == "(" && n > 1 && p.toks[n-2].k == tIdent && (p.toks[n-2].s == "datetime" || p.toks[n-2].s == "date") {
				if e := strings.IndexByte(s[i:], ')'); e > 0 && !strings.ContainsAny(s[i:i+e], "\"'(") {
					add(tString, i, i+e, s[i:i+e], nil)
				}
			}
		}
	}
	end := token{k: tEOF, at: len(s)}
	p.toks = append(p.toks, end, end, end) // so that looking ahead always finds something
	return nil
}

// ---- expressions ---------------------------------------------------------------

type node struct {
	op   string // lit, col, call, bin, un, idx, dot, star, list, between, table
	s    string // name or operator
	v    any
	kids []*node
	at   int
	q    *query // a table in brackets, for in (...)
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.k != tEOF {
		p.i++
	}
	return t
}
func (p *parser) isOp(s string) bool   { t := p.peek(); return t.k == tOp && t.s == s }
func (p *parser) isWord(s string) bool { t := p.peek(); return t.k == tIdent && t.s == s }
func (p *parser) takeOp(s string) bool {
	ok := p.isOp(s)
	if ok {
		p.i++
	}
	return ok
}
func (p *parser) takeWord(s string) bool {
	ok := p.isWord(s)
	if ok {
		p.i++
	}
	return ok
}

func (t token) show() string {
	switch t.k {
	case tEOF:
		return "the end"
	case tString:
		return strconv.Quote(t.s)
	}
	return "'" + t.s + "'"
}

func (p *parser) need(op, why string) *Error {
	if p.takeOp(op) {
		return nil
	}
	return p.errAt(p.peek().at, "expected %s %s, but found %s", op, why, p.peek().show())
}

func (p *parser) expr() (*node, *Error) { return p.or() }

func (p *parser) or() (*node, *Error) {
	l, err := p.and()
	for err == nil && p.isWord("or") {
		at := p.next().at
		var r *node
		if r, err = p.and(); err == nil {
			l = &node{op: "bin", s: "or", kids: []*node{l, r}, at: at}
		}
	}
	return l, err
}

func (p *parser) and() (*node, *Error) {
	l, err := p.cmp()
	for err == nil && p.isWord("and") {
		at := p.next().at
		var r *node
		if r, err = p.cmp(); err == nil {
			l = &node{op: "bin", s: "and", kids: []*node{l, r}, at: at}
		}
	}
	return l, err
}

var wordOps = map[string]bool{"contains": true, "contains_cs": true, "has": true, "has_cs": true, "has_any": true, "has_all": true, "startswith": true, "startswith_cs": true, "endswith": true, "endswith_cs": true,
	"hasprefix": true, "hassuffix": true, "in": true, "between": true, "matches": true}

func (p *parser) cmp() (*node, *Error) {
	l, err := p.add()
	if err != nil {
		return nil, err
	}
	t := p.peek()
	op := ""
	switch {
	case t.k == tOp && (t.s == "==" || t.s == "!=" || t.s == "<>" || t.s == "=~" || t.s == "!~" || t.s == "<" || t.s == ">" || t.s == "<=" || t.s == ">=" || t.s == "in~" || t.s == "!in~"):
		op = t.s
		p.i++
	case t.k == tOp && t.s == "=":
		return nil, p.errAt(t.at, "one = gives a name to a column. To compare, use == (exactly the same) or =~ (capitals don't matter)")
	case t.k == tIdent && wordOps[t.s]:
		op = t.s
		p.i++
	case t.k == tOp && t.s == "!" && p.toks[p.i+1].k == tIdent && wordOps[p.toks[p.i+1].s]:
		op = "!" + p.toks[p.i+1].s
		p.i += 2
	}
	if op == "" {
		return l, nil
	}
	if op == "matches" || op == "!matches" {
		if !p.takeWord("regex") {
			return nil, p.errAt(p.peek().at, "write matches regex, then the pattern in quotes")
		}
	}
	base := strings.TrimPrefix(op, "!")
	switch base {
	case "between":
		if e := p.need("(", "after between, as in between (1 .. 10)"); e != nil {
			return nil, e
		}
		a, e := p.add()
		if e != nil {
			return nil, e
		}
		if e := p.need("..", "between the two values"); e != nil {
			return nil, e
		}
		b, e := p.add()
		if e != nil {
			return nil, e
		}
		if e := p.need(")", "to close between"); e != nil {
			return nil, e
		}
		return &node{op: "bin", s: op, kids: []*node{l, a, b}, at: t.at}, nil
	case "in", "in~", "has_any", "has_all":
		if e := p.need("(", `after `+op+`, as in `+op+` ("one", "two")`); e != nil {
			return nil, e
		}
		n := &node{op: "bin", s: op, kids: []*node{l}, at: t.at}
		if p.startsTable() {
			q, e := p.pipeline()
			if e != nil {
				return nil, e
			}
			n.q = q
		} else {
			for !p.isOp(")") {
				x, e := p.expr()
				if e != nil {
					return nil, e
				}
				if n.kids = append(n.kids, x); !p.takeOp(",") {
					break
				}
			}
		}
		if e := p.need(")", "to close the list"); e != nil {
			return nil, e
		}
		return n, nil
	}
	r, err := p.add()
	if err != nil {
		return nil, err
	}
	return &node{op: "bin", s: op, kids: []*node{l, r}, at: t.at}, nil
}

// startsTable: is the next thing a table rather than a value? A name followed by
// a | is; a name alone is looked up later.
func (p *parser) startsTable() bool {
	t, n := p.peek(), p.toks[min(p.i+1, len(p.toks)-1)]
	return t.k == tIdent && ((n.k == tOp && n.s == "|") || t.s == "union" || t.s == "search")
}

func (p *parser) add() (*node, *Error) {
	l, err := p.mul()
	for err == nil && (p.isOp("+") || p.isOp("-")) {
		t := p.next()
		var r *node
		if r, err = p.mul(); err == nil {
			l = &node{op: "bin", s: t.s, kids: []*node{l, r}, at: t.at}
		}
	}
	return l, err
}

func (p *parser) mul() (*node, *Error) {
	l, err := p.unary()
	for err == nil && (p.isOp("*") || p.isOp("/") || p.isOp("%")) {
		t := p.next()
		var r *node
		if r, err = p.unary(); err == nil {
			l = &node{op: "bin", s: t.s, kids: []*node{l, r}, at: t.at}
		}
	}
	return l, err
}

func (p *parser) unary() (*node, *Error) {
	if p.deep++; p.deep > 200 {
		return nil, p.errAt(p.peek().at, "there are too many brackets inside each other")
	}
	defer func() { p.deep-- }()
	if p.isOp("-") || p.isOp("+") {
		t := p.next()
		x, err := p.unary()
		if err != nil || t.s == "+" {
			return x, err
		}
		return &node{op: "un", s: "-", kids: []*node{x}, at: t.at}, nil
	}
	return p.postfix()
}

func (p *parser) postfix() (*node, *Error) {
	x, err := p.primary()
	for err == nil {
		switch {
		case p.isOp(".") && p.toks[p.i+1].k == tIdent:
			at := p.next().at
			x = &node{op: "idx", kids: []*node{x, {op: "lit", v: p.next().s}}, at: at}
		case p.isOp("["):
			at := p.next().at
			i, e := p.expr()
			if e != nil {
				return nil, e
			}
			if e := p.need("]", "to close the ["); e != nil {
				return nil, e
			}
			x = &node{op: "idx", kids: []*node{x, i}, at: at}
		default:
			return x, nil
		}
	}
	return x, err
}

func (p *parser) primary() (*node, *Error) {
	t := p.next()
	switch t.k {
	case tNumber, tSpan:
		return &node{op: "lit", v: t.val, at: t.at}, nil
	case tString:
		return &node{op: "lit", v: t.s, at: t.at}, nil
	case tOp:
		switch t.s {
		case "(":
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			return x, p.need(")", "to close the bracket")
		case "*":
			return &node{op: "star", at: t.at}, nil
		case "[":
			if p.peek().k == tString { // ["a column with spaces"]
				n := p.next()
				return &node{op: "col", s: n.s, at: n.at}, p.need("]", "after the column's name")
			}
		}
	case tIdent:
		switch t.s {
		case "true", "false":
			return &node{op: "lit", v: t.s == "true", at: t.at}, nil
		}
		if p.isOp("(") {
			if t.s == "datetime" || t.s == "timespan" || t.s == "dynamic" || t.s == "date" || t.s == "time" {
				return p.typed(t)
			}
			p.i++
			n := &node{op: "call", s: t.s, at: t.at}
			if t.s == "toscalar" || t.s == "materialize" {
				q, err := p.pipeline()
				if err != nil {
					return nil, err
				}
				n.q = q
				return n, p.need(")", "to close "+t.s+"(")
			}
			for !p.isOp(")") {
				var x *node
				var err *Error
				if p.peek().k == tIdent && p.toks[p.i+1].k == tOp && p.toks[p.i+1].s == "=" {
					p.i += 2 // a named argument: its name doesn't matter here
				}
				if x, err = p.expr(); err != nil {
					return nil, err
				}
				if n.kids = append(n.kids, x); !p.takeOp(",") {
					break
				}
			}
			return n, p.need(")", "to close "+t.s+"(")
		}
		return &node{op: "col", s: t.s, at: t.at}, nil
	}
	return nil, p.errAt(t.at, "a value or column is missing here: found %s", t.show())
}

// typed reads datetime(2026-12-27), timespan(1d) and dynamic([...]), whose
// insides are not ordinary expressions.
func (p *parser) typed(t token) (*node, *Error) {
	open := p.next()
	depth, from := 1, open.at+1
	for depth > 0 {
		x := p.next()
		switch {
		case x.k == tEOF:
			return nil, p.errAt(open.at, "this bracket is never closed")
		case x.k == tOp && (x.s == "("):
			depth++
		case x.k == tOp && x.s == ")":
			if depth--; depth == 0 {
				in := strings.TrimSpace(p.src[from:x.at])
				var v any
				switch t.s {
				case "dynamic":
					if v = parseJSON(in); v == nil && in != "null" {
						if v = parseJSON(strings.ReplaceAll(in, "'", `"`)); v == nil {
							return nil, p.errAt(from, "dynamic(...) needs JSON inside, such as [\"a\", \"b\"]")
						}
					}
				case "datetime", "date":
					in = strings.Trim(in, `"'`)
					tm, ok := toTime(in)
					if !ok && in != "null" {
						return nil, p.errAt(from, "%s isn't a date. Write it as 2026-12-31 or 2026-12-31 18:30", in)
					}
					if ok {
						v = tm
					}
				default:
					d, ok := toSpan(strings.Trim(in, `"'`))
					if !ok {
						return nil, p.errAt(from, "%s isn't a length of time", in)
					}
					v = d
				}
				return &node{op: "lit", v: v, at: t.at}, nil
			}
		}
	}
	return nil, nil
}

// ---- pipelines -----------------------------------------------------------------

type named struct {
	name string
	x    *node
	desc bool
	null string // first, last
}

type step struct {
	op    string
	at    int
	x     *node
	cols  []named
	by    []named
	n     *node
	q     []*query
	kind  string
	opts  map[string]*node
	names []string
	parts []part // for parse
}

type part struct { // of parse: a text to find, or a column to fill
	text, col, typ string
	star           bool
}

type query struct {
	table string
	at    int
	src   *step // union, search, print, range, datatable
	steps []*step
}

type let struct {
	name string
	x    *node
	q    *query
	at   int
}

type program struct {
	lets []let
	q    *query
}

func parseProgram(src string) (*program, *parser, *Error) {
	p := &parser{src: src}
	if err := p.lex(); err != nil {
		return nil, p, err
	}
	pr := &program{}
	for {
		for p.takeOp(";") {
		}
		if p.peek().k == tEOF {
			break
		}
		if p.isWord("let") && p.toks[p.i+1].k == tIdent {
			p.i++
			n := p.next()
			if e := p.need("=", "after the name"); e != nil {
				return nil, p, e
			}
			l := let{name: n.s, at: n.at}
			var err *Error
			if p.isOp("(") && p.looksLikeFunction() {
				return nil, p, p.errAt(p.peek().at, "making your own functions with let isn't supported yet. A value or a table works: let bad = SecurityEvent | where EventID == 4625;")
			}
			if p.startsTable() || (p.peek().k == tIdent && (p.peek().s == "datatable" || p.peek().s == "range" || p.peek().s == "print")) {
				l.q, err = p.pipeline()
			} else {
				l.x, err = p.expr()
			}
			if err != nil {
				return nil, p, err
			}
			if e := p.need(";", "at the end of let"); e != nil {
				return nil, p, e
			}
			pr.lets = append(pr.lets, l)
			continue
		}
		if pr.q != nil {
			return nil, p, p.errAt(p.peek().at, "only one search can run at a time")
		}
		q, err := p.pipeline()
		if err != nil {
			return nil, p, err
		}
		pr.q = q
		if t := p.peek(); t.k != tEOF && !(t.k == tOp && t.s == ";") {
			return nil, p, p.errAt(t.at, "%s wasn't expected here. Steps are separated by |", t.show())
		}
	}
	if pr.q == nil {
		return nil, p, p.errAt(0, "write a search first. Start with the name of a table")
	}
	return pr, p, nil
}

func (p *parser) looksLikeFunction() bool {
	depth := 0
	for i := p.i; i < len(p.toks); i++ {
		if t := p.toks[i]; t.k == tOp {
			switch t.s {
			case "(":
				depth++
			case ")":
				if depth--; depth == 0 {
					n := p.toks[i+1]
					return n.k == tOp && n.s == "{"
				}
			}
		}
	}
	return false
}

func (p *parser) pipeline() (*query, *Error) {
	if p.deep++; p.deep > 200 {
		return nil, p.errAt(p.peek().at, "there are too many brackets inside each other")
	}
	defer func() { p.deep-- }()
	t := p.peek()
	q := &query{at: t.at}
	switch {
	case t.k == tOp && t.s == "(":
		p.i++
		in, err := p.pipeline()
		if err != nil {
			return nil, err
		}
		if e := p.need(")", "to close the table"); e != nil {
			return nil, e
		}
		q = in
	case t.k != tIdent:
		return nil, p.errAt(t.at, "a search starts with the name of a table, not %s", t.show())
	case t.s == "union" || t.s == "search" || t.s == "print" || t.s == "range" || t.s == "datatable":
		s, err := p.source()
		if err != nil {
			return nil, err
		}
		q.src = s
	default:
		p.i++
		q.table = t.s
	}
	for p.takeOp("|") {
		s, err := p.step()
		if err != nil {
			return nil, err
		}
		q.steps = append(q.steps, s)
	}
	return q, nil
}

func (p *parser) options() map[string]*node {
	o := map[string]*node{}
	for p.peek().k == tIdent && p.toks[p.i+1].k == tOp && p.toks[p.i+1].s == "=" {
		k := p.next().s
		p.i++
		t := p.next()
		n := &node{op: "lit", v: t.s, at: t.at}
		if t.val != nil {
			n.v = t.val
		}
		o[k] = n
	}
	return o
}

func (p *parser) source() (*step, *Error) {
	t := p.next()
	s := &step{op: t.s, at: t.at}
	switch t.s {
	case "union":
		return s, p.union(s)
	case "search":
		return s, p.search(s)
	case "print":
		var err *Error
		s.cols, err = p.columns(false)
		return s, err
	case "range":
		c := p.next()
		if c.k != tIdent {
			return nil, p.errAt(c.at, "range needs a column name: range n from 1 to 10 step 1")
		}
		s.names = []string{c.s}
		for _, w := range []string{"from", "to", "step"} {
			if !p.takeWord(w) {
				return nil, p.errAt(p.peek().at, "expected %s: range n from 1 to 10 step 1", w)
			}
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			s.cols = append(s.cols, named{name: w, x: x})
		}
		return s, nil
	}
	// datatable (a:string, b:long) [ ... ]
	if e := p.need("(", "after datatable"); e != nil {
		return nil, e
	}
	for !p.isOp(")") {
		c := p.next()
		if e := p.need(":", "after the column's name"); e != nil {
			return nil, e
		}
		s.names = append(s.names, c.s)
		s.parts = append(s.parts, part{typ: p.next().s})
		if !p.takeOp(",") {
			break
		}
	}
	if e := p.need(")", "after the columns"); e != nil {
		return nil, e
	}
	if e := p.need("[", "before the values"); e != nil {
		return nil, e
	}
	for !p.isOp("]") {
		x, err := p.expr()
		if err != nil {
			return nil, err
		}
		if s.cols = append(s.cols, named{x: x}); !p.takeOp(",") {
			break
		}
	}
	return s, p.need("]", "after the values")
}

func (p *parser) union(s *step) *Error {
	s.opts = p.options()
	for {
		t := p.peek()
		if t.k == tOp && t.s == "*" {
			p.i++
			s.kind = "*"
		} else {
			var q *query
			var err *Error
			if t.k == tOp && t.s == "(" {
				p.i++
				if q, err = p.pipeline(); err == nil {
					err = p.need(")", "to close the table")
				}
			} else if t.k == tIdent {
				p.i++
				q = &query{table: t.s, at: t.at}
			} else {
				err = p.errAt(t.at, "union needs the names of tables")
			}
			if err != nil {
				return err
			}
			s.q = append(s.q, q)
		}
		if !p.takeOp(",") {
			return nil
		}
	}
}

func (p *parser) search(s *step) *Error {
	s.opts = p.options()
	if p.takeWord("in") {
		if e := p.need("(", "after in"); e != nil {
			return e
		}
		for !p.isOp(")") {
			t := p.next()
			if s.q = append(s.q, &query{table: t.s, at: t.at}); !p.takeOp(",") {
				break
			}
		}
		if e := p.need(")", "after the tables"); e != nil {
			return e
		}
	}
	x, err := p.expr()
	s.x = x
	return err
}

// columns reads a, b = expr, c ... Used by project, extend, summarize and print.
func (p *parser) columns(sorted bool) (out []named, err *Error) {
	for {
		c := named{}
		if t, n := p.peek(), p.toks[min(p.i+1, len(p.toks)-1)]; t.k == tIdent && n.k == tOp && n.s == "=" {
			c.name = t.s
			p.i += 2
		}
		if c.x, err = p.expr(); err != nil {
			return nil, err
		}
		if sorted {
			c.desc = true
			if p.takeWord("asc") {
				c.desc = false
			} else {
				p.takeWord("desc")
			}
			if p.takeWord("nulls") {
				c.null = p.next().s
			}
		}
		out = append(out, c)
		if !p.takeOp(",") {
			return out, nil
		}
	}
}

var steps = []string{"where", "filter", "project", "project-away", "project-keep", "project-rename", "project-reorder", "extend", "summarize", "count", "take", "limit", "top", "sort", "order", "distinct", "join", "lookup", "union", "search", "parse", "mv-expand", "mvexpand", "render", "getschema", "serialize", "sample", "as"}

func (p *parser) step() (*step, *Error) {
	t := p.next()
	if t.k != tIdent {
		return nil, p.errAt(t.at, "after | comes a step such as where, summarize or project, not %s", t.show())
	}
	name := t.s
	if (name == "project" || name == "mv") && p.isOp("-") && !p.peek().sp && p.toks[p.i+1].k == tIdent {
		p.i++
		name += "-" + p.next().s
	}
	s := &step{op: name, at: t.at}
	var err *Error
	switch name {
	case "where", "filter":
		s.op = "where"
		s.x, err = p.expr()
	case "search":
		err = p.search(s)
	case "project", "extend", "print", "project-rename":
		if name == "project" && (p.isOp("|") || p.peek().k == tEOF) {
			return nil, p.errAt(p.peek().at, "project needs the columns you want to see")
		}
		s.cols, err = p.columns(false)
	case "distinct", "project-away", "project-keep", "project-reorder":
		for {
			c := p.next()
			if c.k == tOp && c.s == "*" {
				s.names = append(s.names, "*")
			} else if c.k == tIdent || c.k == tString {
				n := c.s
				for p.isOp("*") && !p.peek().sp { // Name*
					p.i++
					n += "*"
				}
				s.names = append(s.names, n)
				s.cols = append(s.cols, named{name: n, x: &node{at: c.at}})
			} else {
				return nil, p.errAt(c.at, "%s needs column names", name)
			}
			if !p.takeOp(",") {
				break
			}
		}
	case "summarize":
		if !p.isWord("by") {
			if s.cols, err = p.columns(false); err != nil {
				return nil, err
			}
		}
		if p.takeWord("by") {
			s.by, err = p.columns(false)
		}
	case "count", "getschema", "serialize":
		if name == "serialize" && !p.isOp("|") && p.peek().k == tIdent {
			s.op = "extend"
			s.cols, err = p.columns(false)
		}
	case "as":
		p.next()
		s.op = "serialize"
	case "take", "limit", "sample":
		s.op = "take"
		s.n, err = p.expr()
	case "top":
		if s.n, err = p.expr(); err != nil {
			return nil, err
		}
		if !p.takeWord("by") {
			return nil, p.errAt(p.peek().at, "top needs by: top 10 by Count")
		}
		s.by, err = p.columns(true)
	case "sort", "order":
		s.op = "sort"
		if !p.takeWord("by") {
			return nil, p.errAt(p.peek().at, "%s needs by: %s by TimeGenerated desc", name, name)
		}
		s.by, err = p.columns(true)
	case "join", "lookup":
		s.op, s.kind = "join", "innerunique"
		if name == "lookup" {
			s.kind = "leftouter"
		}
		if k := p.options()["kind"]; k != nil {
			s.kind = fmt.Sprint(k.v)
		}
		var q *query
		if q, err = p.pipelineIn(); err != nil {
			return nil, err
		}
		s.q = []*query{q}
		if !p.takeWord("on") {
			return nil, p.errAt(p.peek().at, "join needs on, with the column both tables share: join (Other) on Account")
		}
		s.by, err = p.columns(false)
	case "union":
		err = p.union(s)
	case "parse", "parse-where":
		p.options()
		if s.x, err = p.postfix(); err != nil {
			return nil, err
		}
		if !p.takeWord("with") {
			return nil, p.errAt(p.peek().at, `parse needs with: parse Message with "user=" User " " *`)
		}
		for {
			c := p.peek()
			if c.k == tString {
				s.parts = append(s.parts, part{text: c.s})
			} else if c.k == tOp && c.s == "*" {
				s.parts = append(s.parts, part{star: true})
			} else if c.k == tIdent {
				q := part{col: c.s, typ: "string"}
				if n := p.toks[p.i+1]; n.k == tOp && n.s == ":" {
					p.i += 2
					q.typ = p.peek().s
				}
				s.parts = append(s.parts, q)
			} else {
				break
			}
			p.i++
		}
	case "mv-expand", "mvexpand":
		s.op = "mv-expand"
		s.cols, err = p.columns(false)
		if p.takeWord("to") { // to typeof(string)
			p.next()
			_ = p.takeOp("(")
			s.kind = p.next().s
			_ = p.takeOp(")")
		}
	case "render":
		s.kind = p.next().s
		if p.takeWord("with") {
			if e := p.need("(", "after with"); e != nil {
				return nil, e
			}
			s.opts = map[string]*node{}
			for !p.isOp(")") && p.peek().k != tEOF {
				for k, v := range p.options() {
					s.opts[k] = v
				}
				if !p.takeOp(",") {
					break
				}
			}
			if e := p.need(")", "to close with"); e != nil {
				return nil, e
			}
		}
	default:
		hint := closest(name, steps)
		if hint != "" {
			return nil, p.errAt(t.at, "there is no step called %s. Did you mean %s?", name, hint)
		}
		return nil, p.errAt(t.at, "the step %s isn't supported yet. There is: %s", name, strings.Join([]string{"where", "project", "extend", "summarize", "count", "top", "sort", "take", "distinct", "join", "union", "parse", "mv-expand", "render"}, ", "))
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (p *parser) pipelineIn() (*query, *Error) {
	if !p.isOp("(") {
		t := p.next()
		if t.k != tIdent {
			return nil, p.errAt(t.at, "a table is missing here")
		}
		return &query{table: t.s, at: t.at}, nil
	}
	p.i++
	q, err := p.pipeline()
	if err != nil {
		return nil, err
	}
	return q, p.need(")", "to close the table")
}

// closest finds the word somebody probably meant.
func closest(w string, all []string) string {
	best, d := "", 3
	lw := strings.ToLower(w)
	for _, a := range all {
		la := strings.ToLower(a)
		if la == lw {
			return a
		}
		if n := distance(lw, la); n < d && n <= max(1, len(w)/3) {
			best, d = a, n
		}
	}
	if best == "" && len(lw) > 3 {
		for _, a := range all {
			if strings.Contains(strings.ToLower(a), lw) {
				return a
			}
		}
	}
	return best
}

func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			c := 1
			if a[i-1] == b[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev = cur
	}
	return prev[len(b)]
}

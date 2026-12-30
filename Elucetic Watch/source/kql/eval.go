package kql

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type fn func(r []any) any

// val is a compiled expression: how to work it out, and what it gives.
type val struct {
	f     fn
	typ   string // "" when it can be anything
	fixed bool   // the same for every row
}

// scope is what an expression can see.
type scope struct {
	c    *compiler
	cols []Col
	aggs *aggs // set inside summarize
	any  bool  // a bare text means "somewhere in the row" (search)
}

func (s *scope) find(name string) int {
	for i, c := range s.cols {
		if c.Name == name {
			return i
		}
	}
	return -1
}

func colNames(cols []Col) []string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = c.Name
	}
	return out
}

func lit(v any) val { return val{func([]any) any { return v }, typeOf(v), true} }

func (s *scope) compile(n *node) (val, *Error) {
	v, err := s.build(n)
	if err == nil && v.fixed && n.op != "lit" { // work it out once
		return val{lit(v.f(nil)).f, v.typ, true}, nil
	}
	return v, err
}

func (s *scope) build(n *node) (val, *Error) {
	p := s.c.p
	switch n.op {
	case "lit":
		return lit(n.v), nil
	case "col":
		if s.aggs == nil || s.aggs.by {
			if i := s.find(n.s); i >= 0 {
				return val{func(r []any) any { return r[i] }, s.cols[i].Type, false}, nil
			}
		}
		if l, ok := s.c.vals[n.s]; ok {
			return l, nil
		}
		if s.aggs != nil && !s.aggs.by {
			return val{}, p.errAt(n.at, "%s has many values here. Use it inside something like max(%s) or make_set(%s), or put it after by", n.s, n.s, n.s)
		}
		if h := closest(n.s, colNames(s.cols)); h != "" {
			return val{}, p.errAt(n.at, "there is no column called %s. Did you mean %s?", n.s, h)
		}
		if _, ok := s.c.tabs[n.s]; ok {
			return val{}, p.errAt(n.at, "%s is a table, not a single value. Use it as in (%s) or toscalar(%s)", n.s, n.s, n.s)
		}
		return val{}, p.errAt(n.at, "there is no column called %s here. A text needs quotes: \"%s\"", n.s, n.s)
	case "star":
		return val{}, p.errAt(n.at, "* can't be used here")
	case "un":
		x, err := s.compile(n.kids[0])
		if err != nil {
			return x, err
		}
		return val{func(r []any) any { return arith("-", int64(0), x.f(r)) }, x.typ, x.fixed}, nil
	case "idx":
		a, err := s.compile(n.kids[0])
		if err != nil {
			return a, err
		}
		b, err := s.compile(n.kids[1])
		if err != nil {
			return b, err
		}
		return val{func(r []any) any { return index(a.f(r), b.f(r)) }, "", a.fixed && b.fixed}, nil
	case "bin":
		return s.binary(n)
	case "call":
		return s.call(n)
	}
	return val{}, p.errAt(n.at, "this can't be used here")
}

func index(a, i any) any {
	if t, ok := a.(string); ok && strings.HasPrefix(strings.TrimSpace(t), "{") {
		a = parseJSON(t)
	}
	switch x := a.(type) {
	case map[string]any:
		k, _ := i.(string)
		return x[k]
	case []any:
		if n, ok := i.(int64); ok {
			if n < 0 {
				n += int64(len(x))
			}
			if n >= 0 && n < int64(len(x)) {
				return x[n]
			}
		}
	}
	return nil
}

func arith(op string, a, b any) any {
	if a == nil || b == nil {
		return nil
	}
	if t, ok := a.(time.Time); ok {
		if d, ok := b.(time.Duration); ok {
			if op == "+" {
				return t.Add(d)
			} else if op == "-" {
				return t.Add(-d)
			}
			return nil
		}
		if u, ok := b.(time.Time); ok && op == "-" {
			return t.Sub(u)
		}
		return nil
	}
	if d, ok := a.(time.Duration); ok {
		switch x := b.(type) {
		case time.Time:
			if op == "+" {
				return x.Add(d)
			}
			return nil
		case time.Duration:
			switch op {
			case "+":
				return d + x
			case "-":
				return d - x
			case "/":
				if x != 0 {
					return float64(d) / float64(x)
				}
			case "%":
				if x != 0 {
					return d % x
				}
			}
			return nil
		}
		f, ok := toFloat(b)
		if ok && op == "*" {
			return time.Duration(float64(d) * f)
		} else if ok && op == "/" && f != 0 {
			return time.Duration(float64(d) / f)
		}
		return nil
	}
	if d, ok := b.(time.Duration); ok {
		if f, ok := toFloat(a); ok && op == "*" {
			return time.Duration(float64(d) * f)
		} else if ok && f == 0 && op == "-" {
			return -d
		}
		return nil
	}
	x, ok1 := a.(int64)
	y, ok2 := b.(int64)
	if ok1 && ok2 {
		switch op {
		case "+":
			return x + y
		case "-":
			return x - y
		case "*":
			return x * y
		case "/":
			if y != 0 {
				return x / y
			}
		case "%":
			if y != 0 {
				return ((x % y) + max(y, -y)) % y
			}
		}
		return nil
	}
	if _, s := a.(string); s {
		return nil
	}
	if _, s := b.(string); s {
		return nil
	}
	f, ok1 := toFloat(a)
	g, ok2 := toFloat(b)
	if !ok1 || !ok2 {
		return nil
	}
	switch op {
	case "+":
		return f + g
	case "-":
		return f - g
	case "*":
		return f * g
	case "/":
		if g != 0 {
			return f / g
		}
	case "%":
		if g != 0 {
			return math.Mod(f, g)
		}
	}
	return nil
}

func (s *scope) regex(n *node, v val) (func(r []any) *regexp.Regexp, *Error) {
	if v.fixed {
		re, err := regexp.Compile(toStr(v.f(nil)))
		if err != nil {
			return nil, s.c.p.errAt(n.at, "this pattern isn't valid: %s", strings.TrimPrefix(err.Error(), "error parsing regexp: "))
		}
		return func([]any) *regexp.Regexp { return re }, nil
	}
	return func(r []any) *regexp.Regexp { re, _ := regexp.Compile(toStr(v.f(r))); return re }, nil
}

func (s *scope) binary(n *node) (val, *Error) {
	p, op := s.c.p, n.s
	base := strings.TrimPrefix(op, "!")
	if op == "!=" || op == "!~" {
		base = op
	}
	not := base != op
	if n.kids[0].op == "star" { // where * has "x"
		if op != "has" && op != "contains" && op != "has_cs" && op != "contains_cs" && op != "startswith" && op != "==" && op != "=~" && op != "matches" {
			return val{}, p.errAt(n.at, "* works with has and contains: where * has \"admin\"")
		}
		var tries []fn
		for i := range s.cols {
			sub := &scope{c: s.c, cols: []Col{{"x", "string"}}}
			m := *n
			m.kids = append([]*node{{op: "col", s: "x", at: n.at}}, n.kids[1:]...)
			v, err := sub.binary(&m)
			if err != nil {
				return v, err
			}
			tries = append(tries, func(r []any) any { return v.f([]any{toStr(r[i])}) })
		}
		return val{func(r []any) any {
			for _, f := range tries {
				if truth(f(r)) {
					return true
				}
			}
			return false
		}, "bool", false}, nil
	}
	ks := make([]val, len(n.kids))
	for i, k := range n.kids {
		if i > 0 && k.op == "col" && strings.HasPrefix(base, "in") && s.c.tabs[k.s] != nil && s.find(k.s) < 0 {
			n.q = &query{table: k.s, at: k.at}
			ks = ks[:1]
			break
		}
		v, err := s.compile(k)
		if err != nil {
			return v, err
		}
		ks[i] = v
	}
	if s.any && (op == "and" || op == "or") {
		for i, k := range n.kids {
			ks[i] = s.anywhere(k, ks[i])
		}
	}
	a := ks[0]
	fixed := true
	for _, k := range ks {
		fixed = fixed && k.fixed
	}
	out := func(f fn) (val, *Error) {
		if not {
			g := f
			f = func(r []any) any { return !truth(g(r)) }
		}
		return val{f, "bool", fixed && n.q == nil}, nil
	}
	if op == "and" || op == "or" {
		b := ks[1]
		for i, k := range ks {
			if k.typ != "" && k.typ != "bool" {
				return val{}, p.errAt(n.kids[i].at, "%s needs something that is true or false on both sides, such as EventID == 4625", op)
			}
		}
		if op == "and" {
			return out(func(r []any) any { return truth(a.f(r)) && truth(b.f(r)) })
		}
		return out(func(r []any) any { return truth(a.f(r)) || truth(b.f(r)) })
	}
	if strings.Contains("+-*/%", op) {
		b := ks[1]
		typ := ""
		switch {
		case a.typ == "string" || b.typ == "string":
			if op == "+" {
				return val{}, p.errAt(n.at, "texts are joined with strcat(a, b), not +")
			}
			return val{}, p.errAt(n.at, "%s works with numbers and times, not with text", op)
		case a.typ == "real" || b.typ == "real":
			if typ = "real"; a.typ == "timespan" || b.typ == "timespan" {
				typ = "timespan"
			}
		case a.typ == "long" && b.typ == "long":
			typ = "long"
		case a.typ == "datetime" && b.typ == "datetime":
			typ = "timespan"
		case a.typ == "datetime" || b.typ == "datetime":
			typ = "datetime"
		case a.typ == "timespan" && b.typ == "timespan" && op == "/":
			typ = "real"
		case a.typ == "timespan" && b.typ != "" || b.typ == "timespan" && a.typ != "":
			typ = "timespan"
		}
		return val{func(r []any) any { return arith(op, a.f(r), b.f(r)) }, typ, fixed}, nil
	}
	mix := func(i int, b val) *Error {
		x, y := a.typ, b.typ
		if x == "string" && isNumber(y) || y == "string" && isNumber(x) {
			name := n.kids[0].s
			if name == "" {
				name = "the left side"
			}
			if x == "string" {
				return p.errAt(n.kids[i].at, "%s is text, so the value needs quotes: \"%s\"", name, toStr(n.kids[i].v))
			}
			return p.errAt(n.kids[i].at, "%s is a number, so leave out the quotes", name)
		}
		if x == "datetime" && isNumber(y) || y == "datetime" && isNumber(x) {
			return p.errAt(n.at, "a time can't be compared with a number. Use ago(1d) or datetime(2026-12-31)")
		}
		if x == "datetime" && y == "timespan" {
			return p.errAt(n.kids[i].at, "to say \"in the last ...\", write ago(%s)", p.toks[p.tokenAt(n.kids[i].at)].s)
		}
		return nil
	}
	switch base {
	case "==", "!=", "<>", "<", ">", "<=", ">=":
		b := ks[1]
		if e := mix(1, b); e != nil {
			return val{}, e
		}
		var t func(c int, ok bool) bool
		switch base {
		case "==":
			t = func(c int, ok bool) bool { return ok && c == 0 }
		case "!=", "<>":
			t = func(c int, ok bool) bool { return !ok || c != 0 }
		case "<":
			t = func(c int, ok bool) bool { return ok && c < 0 }
		case ">":
			t = func(c int, ok bool) bool { return ok && c > 0 }
		case "<=":
			t = func(c int, ok bool) bool { return ok && c <= 0 }
		case ">=":
			t = func(c int, ok bool) bool { return ok && c >= 0 }
		}
		return out(func(r []any) any { return t(compare(a.f(r), b.f(r))) })
	case "=~":
		b := ks[1]
		return out(func(r []any) any { return strings.EqualFold(toStr(a.f(r)), toStr(b.f(r))) })
	case "!~":
		b := ks[1]
		return out(func(r []any) any { return !strings.EqualFold(toStr(a.f(r)), toStr(b.f(r))) })
	case "between":
		lo, hi := ks[1], ks[2]
		if e := mix(1, lo); e != nil {
			return val{}, e
		}
		return out(func(r []any) any {
			x, l, h := a.f(r), lo.f(r), hi.f(r)
			if t, ok := l.(time.Time); ok { // between (start .. 1d)
				if d, ok := h.(time.Duration); ok {
					h = t.Add(d)
				}
			}
			c, ok := compare(x, l)
			d, ok2 := compare(x, h)
			return ok && ok2 && c >= 0 && d <= 0
		})
	case "matches":
		re, err := s.regex(n.kids[1], ks[1])
		if err != nil {
			return val{}, err
		}
		return out(func(r []any) any { x := re(r); return x != nil && x.MatchString(toStr(a.f(r))) })
	case "in", "in~", "has_any", "has_all":
		var list func(r []any) []any
		still := true
		if n.q != nil {
			vals, err := s.c.firstColumn(n.q)
			if err != nil {
				return val{}, err
			}
			list, still = func([]any) []any { return vals }, true
		} else {
			for i, k := range ks[1:] {
				if e := mix(i+1, k); e != nil && !strings.HasPrefix(base, "has") {
					return val{}, e
				}
			}
			get := func(r []any) (out []any) {
				for _, k := range ks[1:] {
					if l, ok := k.f(r).([]any); ok {
						out = append(out, l...)
					} else {
						out = append(out, k.f(r))
					}
				}
				return
			}
			list = get
			for _, k := range ks[1:] {
				still = still && k.fixed
			}
			if still {
				l := get(nil)
				list = func([]any) []any { return l }
			}
		}
		if strings.HasPrefix(base, "has") {
			all := base == "has_all"
			return out(func(r []any) any {
				t := strings.ToLower(toStr(a.f(r)))
				for _, w := range list(r) {
					if hasWord(t, strings.ToLower(toStr(w)), true, true) != all {
						return !all
					}
				}
				return all
			})
		}
		fold := base == "in~"
		key := func(v any) string {
			if x, ok := v.(string); ok && fold {
				v = strings.ToLower(x)
			}
			return string(keyOf(nil, v))
		}
		var known map[string]bool
		return out(func(r []any) any {
			set := known
			if set == nil {
				set = map[string]bool{}
				for _, v := range list(r) {
					set[key(v)] = true
				}
				if still {
					known = set
				}
			}
			return set[key(a.f(r))]
		})
	}
	// Text operators.
	b, cs := ks[1], strings.HasSuffix(base, "_cs")
	word := strings.TrimSuffix(base, "_cs")
	if isNumber(a.typ) {
		return val{}, p.errAt(n.at, "%s works on text, and %s is a number. Use == instead", base, n.kids[0].s)
	}
	var test func(t, w string) bool
	switch word {
	case "contains":
		test = strings.Contains
	case "has":
		test = func(t, w string) bool { return hasWord(t, w, true, true) }
	case "hasprefix":
		test = func(t, w string) bool { return hasWord(t, w, true, false) }
	case "hassuffix":
		test = func(t, w string) bool { return hasWord(t, w, false, true) }
	case "startswith":
		test = strings.HasPrefix
	case "endswith":
		test = strings.HasSuffix
	default:
		return val{}, p.errAt(n.at, "%s isn't supported yet", op)
	}
	if cs {
		return out(func(r []any) any { return test(toStr(a.f(r)), toStr(b.f(r))) })
	}
	if b.fixed {
		w := strings.ToLower(toStr(b.f(nil)))
		return out(func(r []any) any { return test(strings.ToLower(toStr(a.f(r))), w) })
	}
	return out(func(r []any) any { return test(strings.ToLower(toStr(a.f(r))), strings.ToLower(toStr(b.f(r)))) })
}

func (p *parser) tokenAt(at int) int {
	for i, t := range p.toks {
		if t.at >= at {
			return i
		}
	}
	return 0
}

// anywhere turns a bare text in search into "somewhere in the row".
func (s *scope) anywhere(n *node, v val) val {
	if n.op != "lit" || v.typ != "string" {
		return v
	}
	w := strings.ToLower(toStr(n.v))
	test := func(t string) bool { return hasWord(t, w, true, true) }
	if strings.Contains(w, "*") {
		re := regexp.MustCompile("(?s)" + strings.ReplaceAll(regexp.QuoteMeta(w), `\*`, ".*"))
		test = re.MatchString
	}
	return val{func(r []any) any {
		for _, x := range r {
			if x != nil && test(strings.ToLower(toStr(x))) {
				return true
			}
		}
		return false
	}, "bool", false}
}

// ---- functions -----------------------------------------------------------------

type function struct {
	min, max int // number of values; max -1: any
	typ      string
	f        func(a []any) any
}

func str1(f func(s string) any) func(a []any) any { return func(a []any) any { return f(toStr(a[0])) } }
func num1(f func(x float64) float64) func(a []any) any {
	return func(a []any) any {
		x, ok := toFloat(a[0])
		if y := f(x); ok && !math.IsNaN(y) && !math.IsInf(y, 0) {
			return y
		}
		return nil
	}
}
func empty(v any) bool { return v == nil || v == "" }
func at(f func(t time.Time) any) func(a []any) any {
	return func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			return f(t.UTC())
		}
		return nil
	}
}
func shift(a []any, i int) int {
	if len(a) > i {
		n, _ := toInt(a[i])
		return int(n)
	}
	return 0
}
func day(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func bin(v, size any) any {
	switch x := v.(type) {
	case time.Time:
		d, ok := toSpan(size)
		if !ok || d <= 0 {
			return nil
		}
		// Kusto counts from the year 1, a Monday: 7d gives weeks that start on Monday.
		return x.UTC().Truncate(d)
	case time.Duration:
		if d, ok := toSpan(size); ok && d > 0 {
			return time.Duration(math.Floor(float64(x)/float64(d))) * d
		}
		return nil
	case int64:
		if n, ok := size.(int64); ok && n > 0 {
			return int64(math.Floor(float64(x)/float64(n))) * n
		}
	}
	f, ok1 := toFloat(v)
	n, ok2 := toFloat(size)
	if !ok1 || !ok2 || n <= 0 {
		return nil
	}
	return math.Floor(f/n) * n
}

var units = map[string]time.Duration{"day": 24 * time.Hour, "hour": time.Hour, "minute": time.Minute, "second": time.Second, "millisecond": time.Millisecond, "week": 7 * 24 * time.Hour}

func addr(v any) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(toStr(v)))
	return a.Unmap(), err == nil
}
func inRange(ip, r any) any {
	a, ok := addr(ip)
	if !ok {
		return nil
	}
	s := toStr(r)
	if !strings.Contains(s, "/") {
		b, ok := addr(s)
		return ok && a == b
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return nil
	}
	return p.Masked().Contains(a)
}

func formatTime(t time.Time, f string) string {
	var b strings.Builder
	for i := 0; i < len(f); {
		j := i
		for j < len(f) && f[j] == f[i] {
			j++
		}
		layout := map[string]string{"yyyy": "2006", "yy": "06", "MM": "01", "M": "1", "dd": "02", "d": "2", "HH": "15", "hh": "03", "mm": "04", "m": "4", "ss": "05", "s": "5", "tt": "PM"}[f[i:j]]
		switch {
		case layout != "":
			b.WriteString(t.Format(layout))
		case f[i] == 'H' && j == i+1:
			b.WriteString(toStr(int64(t.Hour())))
		case f[i] == 'f' || f[i] == 'F':
			b.WriteString((t.Format(".0000000"))[1 : 1+min(j-i, 7)])
		default:
			b.WriteString(f[i:j])
		}
		i = j
	}
	return b.String()
}

var funcs = map[string]function{
	"not":        {1, 1, "bool", func(a []any) any { return !truth(a[0]) }},
	"isempty":    {1, 1, "bool", func(a []any) any { return empty(a[0]) }},
	"isnotempty": {1, 1, "bool", func(a []any) any { return !empty(a[0]) }},
	"notempty":   {1, 1, "bool", func(a []any) any { return !empty(a[0]) }},
	"isnull":     {1, 1, "bool", func(a []any) any { return a[0] == nil }},
	"isnotnull":  {1, 1, "bool", func(a []any) any { return a[0] != nil }},
	"iff": {3, 3, "2", func(a []any) any {
		if truth(a[0]) {
			return a[1]
		}
		return a[2]
	}},
	"iif": {3, 3, "2", func(a []any) any {
		if truth(a[0]) {
			return a[1]
		}
		return a[2]
	}},
	"case": {3, -1, "2", func(a []any) any {
		for i := 0; i+1 < len(a); i += 2 {
			if truth(a[i]) {
				return a[i+1]
			}
		}
		return a[len(a)-1]
	}},
	"coalesce": {1, -1, "1", func(a []any) any {
		for _, v := range a {
			if !empty(v) {
				return v
			}
		}
		return nil
	}},
	"strcat": {1, -1, "string", func(a []any) any {
		var b strings.Builder
		for _, v := range a {
			b.WriteString(toStr(v))
		}
		return b.String()
	}},
	"strcat_delim": {2, -1, "string", func(a []any) any {
		var p []string
		for _, v := range a[1:] {
			p = append(p, toStr(v))
		}
		return strings.Join(p, toStr(a[0]))
	}},
	"strcat_array": {2, 2, "string", func(a []any) any {
		l, _ := a[0].([]any)
		var p []string
		for _, v := range l {
			p = append(p, toStr(v))
		}
		return strings.Join(p, toStr(a[1]))
	}},
	"strlen":  {1, 1, "long", str1(func(s string) any { return int64(utf8.RuneCountInString(s)) })},
	"tolower": {1, 1, "string", str1(func(s string) any { return strings.ToLower(s) })},
	"toupper": {1, 1, "string", str1(func(s string) any { return strings.ToUpper(s) })},
	"reverse": {1, 1, "string", str1(func(s string) any {
		r := []rune(s)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		return string(r)
	})},
	"countof":        {2, 2, "long", func(a []any) any { return int64(strings.Count(toStr(a[0]), toStr(a[1]))) }},
	"indexof":        {2, 2, "long", func(a []any) any { return int64(strings.Index(toStr(a[0]), toStr(a[1]))) }},
	"replace_string": {3, 3, "string", func(a []any) any { return strings.ReplaceAll(toStr(a[0]), toStr(a[1]), toStr(a[2])) }},
	"split": {2, 3, "dynamic", func(a []any) any {
		var o []any
		for _, x := range strings.Split(toStr(a[0]), toStr(a[1])) {
			o = append(o, x)
		}
		if len(a) == 3 {
			return []any{index(o, a[2])}
		}
		return o
	}},
	"substring": {2, 3, "string", func(a []any) any {
		r := []rune(toStr(a[0]))
		from := max(0, min(shift(a, 1), len(r)))
		to := len(r)
		if len(a) == 3 {
			to = max(from, min(len(r), from+shift(a, 2)))
		}
		return string(r[from:to])
	}},
	"tostring": {1, 1, "string", func(a []any) any { return toStr(a[0]) }},
	"toint": {1, 1, "long", func(a []any) any {
		if n, ok := toInt(a[0]); ok {
			return n
		}
		return nil
	}},
	"tolong": {1, 1, "long", func(a []any) any {
		if n, ok := toInt(a[0]); ok {
			return n
		}
		return nil
	}},
	"int": {1, 1, "long", func(a []any) any {
		if n, ok := toInt(a[0]); ok {
			return n
		}
		return nil
	}},
	"long": {1, 1, "long", func(a []any) any {
		if n, ok := toInt(a[0]); ok {
			return n
		}
		return nil
	}},
	"real": {1, 1, "real", func(a []any) any {
		if f, ok := toFloat(a[0]); ok {
			return f
		}
		return nil
	}},
	"todouble": {1, 1, "real", func(a []any) any {
		if f, ok := toFloat(a[0]); ok {
			return f
		}
		return nil
	}},
	"toreal": {1, 1, "real", func(a []any) any {
		if f, ok := toFloat(a[0]); ok {
			return f
		}
		return nil
	}},
	"tobool": {1, 1, "bool", func(a []any) any {
		if s, ok := a[0].(string); ok {
			return strings.EqualFold(s, "true") || s == "1"
		}
		return truth(a[0])
	}},
	"todatetime": {1, 1, "datetime", func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			return t
		}
		return nil
	}},
	"totimespan": {1, 1, "timespan", func(a []any) any {
		if t, ok := toSpan(a[0]); ok {
			return t
		}
		return nil
	}},
	"todynamic": {1, 1, "dynamic", func(a []any) any {
		if s, ok := a[0].(string); ok {
			return parseJSON(s)
		}
		return a[0]
	}},
	"parse_json": {1, 1, "dynamic", func(a []any) any {
		if s, ok := a[0].(string); ok {
			return parseJSON(s)
		}
		return a[0]
	}},
	"bin":         {2, 2, "1", func(a []any) any { return bin(a[0], a[1]) }},
	"floor":       {2, 2, "1", func(a []any) any { return bin(a[0], a[1]) }},
	"startofhour": {1, 1, "datetime", at(func(t time.Time) any { return t.Truncate(time.Hour) })},
	"startofday": {1, 2, "datetime", func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			return day(t.UTC()).AddDate(0, 0, shift(a, 1))
		}
		return nil
	}},
	"endofday": {1, 2, "datetime", func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			return day(t.UTC()).AddDate(0, 0, shift(a, 1)+1).Add(-100)
		}
		return nil
	}},
	"startofweek": {1, 2, "datetime", func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			t = day(t.UTC())
			return t.AddDate(0, 0, 7*shift(a, 1)-int(t.Weekday()))
		}
		return nil
	}},
	"startofmonth": {1, 2, "datetime", func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			t = t.UTC()
			return time.Date(t.Year(), t.Month()+time.Month(shift(a, 1)), 1, 0, 0, 0, 0, time.UTC)
		}
		return nil
	}},
	"dayofweek":   {1, 1, "timespan", at(func(t time.Time) any { return time.Duration(t.Weekday()) * 24 * time.Hour })},
	"dayofmonth":  {1, 1, "long", at(func(t time.Time) any { return int64(t.Day()) })},
	"hourofday":   {1, 1, "long", at(func(t time.Time) any { return int64(t.Hour()) })},
	"monthofyear": {1, 1, "long", at(func(t time.Time) any { return int64(t.Month()) })},
	"getyear":     {1, 1, "long", at(func(t time.Time) any { return int64(t.Year()) })},
	"format_datetime": {2, 2, "string", func(a []any) any {
		if t, ok := toTime(a[0]); ok {
			return formatTime(t.UTC(), toStr(a[1]))
		}
		return ""
	}},
	"format_timespan": {2, 2, "string", func(a []any) any { d, _ := toSpan(a[0]); return formatTime(time.Time{}.Add(d), toStr(a[1])) }},
	"datetime_add": {3, 3, "datetime", func(a []any) any {
		t, ok := toTime(a[2])
		n := shift(a, 1)
		if !ok {
			return nil
		}
		switch u := toStr(a[0]); u {
		case "month":
			return t.AddDate(0, n, 0)
		case "year":
			return t.AddDate(n, 0, 0)
		default:
			return t.Add(units[u] * time.Duration(n))
		}
	}},
	"datetime_diff": {3, 3, "long", func(a []any) any {
		t, ok := toTime(a[1])
		u, ok2 := toTime(a[2])
		s := units[toStr(a[0])]
		if !ok || !ok2 || s == 0 {
			return nil
		}
		return int64(t.UTC().Truncate(s).Sub(u.UTC().Truncate(s)) / s)
	}},
	"abs": {1, 1, "1", func(a []any) any {
		switch x := a[0].(type) {
		case int64:
			return max(x, -x)
		case time.Duration:
			return x.Abs()
		}
		if f, ok := toFloat(a[0]); ok {
			return math.Abs(f)
		}
		return nil
	}},
	"round": {1, 2, "real", func(a []any) any {
		f, ok := toFloat(a[0])
		if !ok {
			return nil
		}
		m := math.Pow(10, float64(shift(a, 1)))
		return math.Round(f*m) / m
	}},
	"ceiling": {1, 1, "real", num1(math.Ceil)},
	"sqrt":    {1, 1, "real", num1(math.Sqrt)},
	"log":     {1, 1, "real", num1(math.Log)},
	"log2":    {1, 1, "real", num1(math.Log2)},
	"log10":   {1, 1, "real", num1(math.Log10)},
	"exp":     {1, 1, "real", num1(math.Exp)},
	"pow": {2, 2, "real", func(a []any) any {
		x, ok := toFloat(a[0])
		y, ok2 := toFloat(a[1])
		if !ok || !ok2 {
			return nil
		}
		return math.Pow(x, y)
	}},
	"min_of": {1, -1, "1", func(a []any) any { return pick(a, -1) }},
	"max_of": {1, -1, "1", func(a []any) any { return pick(a, 1) }},
	"array_length": {1, 1, "long", func(a []any) any {
		if l, ok := a[0].([]any); ok {
			return int64(len(l))
		}
		return nil
	}},
	"array_sort_asc":  {1, 1, "dynamic", func(a []any) any { return sorted(a[0], false) }},
	"array_sort_desc": {1, 1, "dynamic", func(a []any) any { return sorted(a[0], true) }},
	"array_index_of": {2, 2, "long", func(a []any) any {
		l, _ := a[0].([]any)
		for i, v := range l {
			if c, ok := compare(v, a[1]); ok && c == 0 {
				return int64(i)
			}
		}
		return int64(-1)
	}},
	"set_has_element": {2, 2, "bool", func(a []any) any {
		l, _ := a[0].([]any)
		for _, v := range l {
			if c, ok := compare(v, a[1]); ok && c == 0 {
				return true
			}
		}
		return false
	}},
	"pack_array": {0, -1, "dynamic", func(a []any) any { return append([]any{}, a...) }},
	"bag_pack":   {0, -1, "dynamic", bag},
	"pack":       {0, -1, "dynamic", bag},
	"bag_keys": {1, 1, "dynamic", func(a []any) any {
		m, _ := a[0].(map[string]any)
		o := []any{}
		for k := range m {
			o = append(o, k)
		}
		return sorted(o, false)
	}},
	"ipv4_is_private": {1, 1, "bool", func(a []any) any {
		if x, ok := addr(a[0]); ok {
			return x.IsPrivate()
		}
		return nil
	}},
	"ipv4_is_in_range": {2, 2, "bool", func(a []any) any { return inRange(a[0], a[1]) }},
	"ipv4_is_match":    {2, 2, "bool", func(a []any) any { return inRange(a[0], a[1]) }},
	"ipv4_is_in_any_range": {2, -1, "bool", func(a []any) any {
		for _, v := range a[1:] {
			l, ok := v.([]any)
			if !ok {
				l = []any{v}
			}
			for _, x := range l {
				if inRange(a[0], x) == true {
					return true
				}
			}
		}
		return false
	}},
	"base64_decode_tostring": {1, 1, "string", str1(func(s string) any {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return nil
		}
		if len(b) > 3 && len(b)%2 == 0 && b[1] == 0 && b[3] == 0 { // PowerShell's -enc: two bytes a letter
			var o []byte
			for i := 0; i < len(b); i += 2 {
				o = append(o, b[i])
			}
			b = o
		}
		if !utf8.Valid(b) {
			return nil
		}
		return string(b)
	})},
	"base64_encode_tostring": {1, 1, "string", str1(func(s string) any { return base64.StdEncoding.EncodeToString([]byte(s)) })},
	"url_decode": {1, 1, "string", str1(func(s string) any {
		if u, err := url.QueryUnescape(s); err == nil {
			return u
		}
		return s
	})},
	"url_encode":  {1, 1, "string", str1(func(s string) any { return url.QueryEscape(s) })},
	"hash_sha256": {1, 1, "string", str1(func(s string) any { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) })},
	"hash_md5":    {1, 1, "string", str1(func(s string) any { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) })},
	"trim": {2, 2, "string", func(a []any) any {
		re, err := regexp.Compile("^(?:" + toStr(a[0]) + ")+|(?:" + toStr(a[0]) + ")+$")
		if err != nil {
			return a[1]
		}
		return re.ReplaceAllString(toStr(a[1]), "")
	}},
}

func bag(a []any) any {
	m := map[string]any{}
	for i := 0; i+1 < len(a); i += 2 {
		m[toStr(a[i])] = a[i+1]
	}
	return m
}

func pick(a []any, want int) any {
	var best any
	for _, v := range a {
		if c, ok := compare(v, best); best == nil || (ok && c == want) {
			best = v
		}
	}
	return best
}

func sorted(v any, desc bool) any {
	l, _ := v.([]any)
	o := append([]any{}, l...)
	sort.SliceStable(o, func(i, j int) bool {
		c, _ := compare(o[i], o[j])
		return c < 0 && !desc || c > 0 && desc
	})
	return o
}

func (s *scope) call(n *node) (val, *Error) {
	p := s.c.p
	if n.s == "toscalar" {
		v, err := s.c.firstColumn(n.q)
		if err != nil {
			return val{}, err
		}
		if len(v) == 0 {
			v = []any{nil}
		}
		return lit(v[0]), nil
	}
	if isAgg(n.s) {
		if s.aggs == nil || s.aggs.by {
			return val{}, p.errAt(n.at, "%s() works on many rows at once, so it belongs after summarize", n.s)
		}
		return s.aggs.add(s, n)
	}
	args := make([]val, len(n.kids))
	fixed := true
	for i, k := range n.kids {
		v, err := s.compile(k)
		if err != nil {
			return v, err
		}
		args[i] = v
		fixed = fixed && v.fixed
	}
	need := func(lo, hi int) *Error {
		if len(args) < lo || (hi >= 0 && len(args) > hi) {
			w := "values"
			if lo == 1 && hi == 1 {
				w = "value"
			}
			if lo == hi {
				return p.errAt(n.at, "%s() needs %d %s, not %d", n.s, lo, w, len(args))
			}
			return p.errAt(n.at, "%s() has the wrong number of values", n.s)
		}
		return nil
	}
	switch n.s {
	case "now", "ago":
		if e := need(0, 1); e != nil {
			return val{}, e
		}
		t := s.c.now
		if len(args) == 1 {
			d, ok := toSpan(args[0].f(nil))
			if !args[0].fixed || !ok {
				return val{}, p.errAt(n.kids[0].at, "%s() needs a length of time, such as %s(1d) or %s(30m)", n.s, n.s, n.s)
			}
			if n.s == "ago" {
				d = -d
			}
			t = t.Add(d)
		} else if n.s == "ago" {
			return val{}, p.errAt(n.at, "ago() needs a length of time, such as ago(1d)")
		}
		return lit(t), nil
	case "extract", "extract_all", "replace_regex":
		var e *Error
		pat := 0
		if n.s == "replace_regex" {
			e, pat = need(3, 3), 1
		} else if n.s == "extract" {
			e = need(3, 4)
		} else {
			e = need(2, 2)
		}
		if e != nil {
			return val{}, e
		}
		re, e := s.regex(n.kids[pat], args[pat])
		if e != nil {
			return val{}, e
		}
		switch n.s {
		case "extract":
			return val{func(r []any) any {
				x, g := re(r), shift([]any{args[1].f(r)}, 0)
				if x == nil {
					return ""
				}
				m := x.FindStringSubmatch(toStr(args[2].f(r)))
				if g < 0 || g >= len(m) {
					return ""
				}
				return m[g]
			}, "string", fixed}, nil
		case "extract_all":
			return val{func(r []any) any {
				o := []any{}
				if x := re(r); x != nil {
					for _, m := range x.FindAllStringSubmatch(toStr(args[1].f(r)), 1000) {
						if len(m) == 2 {
							o = append(o, m[1])
						} else if len(m) == 1 {
							o = append(o, m[0])
						} else {
							g := []any{}
							for _, x := range m[1:] {
								g = append(g, x)
							}
							o = append(o, g)
						}
					}
				}
				return o
			}, "dynamic", fixed}, nil
		}
		return val{func(r []any) any {
			x := re(r)
			if x == nil {
				return args[0].f(r)
			}
			return x.ReplaceAllString(toStr(args[0].f(r)), reGroup.ReplaceAllString(strings.ReplaceAll(toStr(args[2].f(r)), "$", "$$"), "${$1}"))
		}, "string", fixed}, nil
	}
	f, ok := funcs[n.s]
	if !ok {
		var names []string
		for k := range funcs {
			names = append(names, k)
		}
		for k := range aggregates {
			names = append(names, k)
		}
		names = append(names, "ago", "now", "extract", "extract_all", "replace_regex")
		sort.Strings(names)
		if h := closest(n.s, names); h != "" {
			return val{}, p.errAt(n.at, "there is no function called %s(). Did you mean %s()?", n.s, h)
		}
		return val{}, p.errAt(n.at, "the function %s() isn't supported yet", n.s)
	}
	if e := need(f.min, f.max); e != nil {
		return val{}, e
	}
	if n.s == "case" && len(args)%2 == 0 {
		return val{}, p.errAt(n.at, "case() goes in pairs, with one last value for everything else: case(a > 9, \"high\", a > 4, \"medium\", \"low\")")
	}
	typ := f.typ
	if typ == "1" || typ == "2" {
		typ = args[int(f.typ[0]-'1')].typ
	}
	return val{func(r []any) any {
		a := make([]any, len(args))
		for i := range args {
			a[i] = args[i].f(r)
		}
		return f.f(a)
	}, typ, fixed}, nil
}

var reGroup = regexp.MustCompile(`\\(\d)`)

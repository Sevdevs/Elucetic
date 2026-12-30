package kql

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"time"
)

// Col is a column of a table or a result.
type Col struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Table is something that can be searched. Scan gives its rows one by one and
// stops when emit says no. It may skip rows outside from..to, which is what the
// search asked for, but doesn't have to.
type Table struct {
	Name string
	What string
	Cols []Col
	Scan func(from, to time.Time, emit func(row []any) bool) error
}

type Options struct {
	Now      time.Time
	From, To time.Time     // only what happened in between; zero: no limit
	MaxRows  int           // rows to give back
	Limit    time.Duration // time it may take
}

// Render is what the search said about drawing its result.
type Render struct {
	Kind  string `json:"kind"`
	Title string `json:"title,omitempty"`
}

type Result struct {
	Cols    []Col    `json:"cols"`
	Rows    [][]any  `json:"rows"`
	Total   int      `json:"total"` // before cutting at MaxRows
	Cut     bool     `json:"cut"`
	Render  *Render  `json:"render,omitempty"`
	Scanned int      `json:"scanned"`
	Took    float64  `json:"took"` // seconds
	Tables  []string `json:"tables"`
}

const maxHeld = 400000 // rows a sort, join or group may keep

type sink struct {
	row  func(r []any) bool // false: enough
	done func()
}

type flow struct { // a compiled query: columns, and how to run it into a sink
	cols []Col
	run  func(out sink) error
}

type compiler struct {
	p       *parser
	tables  map[string]*Table
	order   []string
	now     time.Time
	opt     Options
	vals    map[string]val
	tabs    map[string]*query
	render  *Render
	ctx     context.Context
	scanned int
	used    map[string]bool
	stop    error
	depth   int
}

// Run runs a search. A mistake in the search comes back as *Error.
func Run(ctx context.Context, src string, tables []*Table, o Options) (*Result, error) {
	began := time.Now()
	if o.Now.IsZero() {
		o.Now = began
	}
	if o.MaxRows == 0 {
		o.MaxRows = 10000
	}
	if o.Limit == 0 {
		o.Limit = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, o.Limit)
	defer cancel()
	pr, p, e := parseProgram(src)
	if e != nil {
		return nil, e
	}
	c := &compiler{p: p, tables: map[string]*Table{}, now: o.Now.UTC(), opt: o, vals: map[string]val{}, tabs: map[string]*query{}, ctx: ctx, used: map[string]bool{}}
	for _, t := range tables {
		c.tables[t.Name] = t
		c.order = append(c.order, t.Name)
	}
	for _, l := range pr.lets {
		if l.q != nil {
			c.tabs[l.name] = l.q
			continue
		}
		if l.x.op == "col" && (c.tables[l.x.s] != nil || c.tabs[l.x.s] != nil) {
			c.tabs[l.name] = &query{table: l.x.s, at: l.x.at}
			continue
		}
		if l.x.op == "call" && l.x.s == "materialize" {
			c.tabs[l.name] = l.x.q
			continue
		}
		v, e := (&scope{c: c}).compile(l.x)
		if e != nil {
			return nil, e
		}
		c.vals[l.name] = v
	}
	f, e := c.query(pr.q)
	if e != nil {
		return nil, e
	}
	res := &Result{Cols: f.cols, Rows: [][]any{}}
	err := f.run(sink{row: func(r []any) bool {
		if res.Total++; len(res.Rows) < o.MaxRows {
			res.Rows = append(res.Rows, append([]any(nil), r...))
		} else if res.Total > maxHeld {
			return false
		}
		return true
	}, done: func() {}})
	if c.stop != nil {
		err = c.stop
	}
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, &Error{Msg: fmt.Sprintf("this search took longer than %.0f seconds. Search a shorter period, or put a where step near the top", o.Limit.Seconds()), Line: 1, Col: 1}
		}
		return nil, err
	}
	for i, col := range res.Cols { // columns whose type only shows in the values
		for _, r := range res.Rows {
			if col.Type != "" {
				break
			}
			col.Type = typeOf(r[i])
		}
		if col.Type == "" {
			col.Type = "string"
		}
		res.Cols[i] = col
	}
	for _, r := range res.Rows {
		for i, v := range r {
			switch x := v.(type) {
			case time.Duration:
				r[i] = spanString(x)
			case time.Time:
				r[i] = x.UTC().Format(time.RFC3339Nano)
			case float64:
				if math.IsNaN(x) || math.IsInf(x, 0) {
					r[i] = nil
				}
			}
		}
	}
	res.Cut, res.Render, res.Scanned, res.Took = res.Total > len(res.Rows), c.render, c.scanned, time.Since(began).Seconds()
	for _, n := range c.order {
		if c.used[n] {
			res.Tables = append(res.Tables, n)
		}
	}
	return res, nil
}

// firstColumn runs a small search and gives the values of its first column.
func (c *compiler) firstColumn(q *query) ([]any, *Error) {
	f, e := c.query(q)
	if e != nil {
		return nil, e
	}
	out := []any{}
	err := f.run(sink{row: func(r []any) bool {
		if len(r) > 0 {
			out = append(out, r[0])
		}
		return len(out) < maxHeld
	}, done: func() {}})
	if err != nil && c.stop == nil {
		c.stop = err
	}
	return out, nil
}

func (c *compiler) full(q *query, n int) bool {
	if n <= maxHeld {
		return false
	}
	c.stop = c.p.errAt(q.at, "this step has to remember more than %d rows. Search a shorter period, or filter with where first", maxHeld)
	return true
}

func (c *compiler) base(q *query, name string, at int, from, to time.Time) (*flow, *Error) {
	if t, ok := c.tabs[name]; ok {
		return c.query(t)
	}
	t := c.tables[name]
	if t == nil {
		names := append([]string{}, c.order...)
		for k := range c.tabs {
			names = append(names, k)
		}
		if h := closest(name, names); h != "" {
			return nil, c.p.errAt(at, "there is no table called %s. Did you mean %s?", name, h)
		}
		return nil, c.p.errAt(at, "there is no table called %s. There is: %s", name, strings.Join(c.order, ", "))
	}
	c.used[name] = true
	if c.opt.From.After(from) {
		from = c.opt.From
	}
	if !c.opt.To.IsZero() && (to.IsZero() || c.opt.To.Before(to)) {
		to = c.opt.To
	}
	tc := -1
	for i, col := range t.Cols {
		if col.Name == "TimeGenerated" {
			tc = i
		}
	}
	return &flow{t.Cols, func(out sink) error {
		var bad error
		err := t.Scan(from, to, func(r []any) bool {
			if c.scanned++; c.scanned%2048 == 0 {
				if bad = c.ctx.Err(); bad != nil {
					return false
				}
			}
			if tc >= 0 {
				if when, ok := r[tc].(time.Time); ok && (when.Before(from) || (!to.IsZero() && when.After(to))) {
					return true
				}
			}
			return out.row(r) && c.stop == nil
		})
		if bad == nil {
			bad = err
		}
		if bad == nil {
			out.done()
		}
		return bad
	}}, nil
}

// window looks for TimeGenerated > ago(...) at the top of a search, so that days
// that can't match are never read.
func (c *compiler) window(q *query) (from, to time.Time) {
	var look func(n *node)
	look = func(n *node) {
		if n == nil || n.op != "bin" {
			return
		}
		if n.s == "and" {
			look(n.kids[0])
			look(n.kids[1])
			return
		}
		if n.kids[0].op != "col" || n.kids[0].s != "TimeGenerated" {
			return
		}
		get := func(i int) (time.Time, bool) {
			v, e := (&scope{c: c}).compile(n.kids[i])
			if e != nil || !v.fixed {
				return time.Time{}, false
			}
			return toTime(v.f(nil))
		}
		switch n.s {
		case ">", ">=", "==":
			if t, ok := get(1); ok && t.After(from) {
				from = t
			}
		case "<", "<=":
			if t, ok := get(1); ok && (to.IsZero() || t.Before(to)) {
				to = t
			}
		case "between":
			if t, ok := get(1); ok && t.After(from) {
				from = t
			}
			if t, ok := get(2); ok && (to.IsZero() || t.Before(to)) {
				to = t
			}
		}
	}
	for _, s := range q.steps {
		if s.op != "where" {
			break
		}
		look(s.x)
	}
	return
}

func (c *compiler) query(q *query) (*flow, *Error) {
	if c.depth++; c.depth > 40 {
		return nil, c.p.errAt(q.at, "these tables use each other in a circle")
	}
	defer func() { c.depth-- }()
	from, to := c.window(q)
	var f *flow
	var err *Error
	if q.src != nil {
		f, err = c.source(q, from, to)
	} else {
		f, err = c.base(q, q.table, q.at, from, to)
	}
	for _, s := range q.steps {
		if err != nil {
			return nil, err
		}
		f, err = c.step(q, f, s)
	}
	return f, err
}

func (c *compiler) unionOf(fs []*flow, src string, names []string) *flow {
	var cols []Col
	at := map[string]int{}
	if src != "" {
		cols, at[src] = append(cols, Col{src, "string"}), 0
	}
	maps := make([][]int, len(fs))
	for i, f := range fs {
		for _, col := range f.cols {
			j, ok := at[col.Name]
			if !ok {
				j = len(cols)
				at[col.Name] = j
				cols = append(cols, col)
			} else if cols[j].Type != col.Type {
				cols[j].Type = ""
			}
			maps[i] = append(maps[i], j)
		}
	}
	return &flow{cols, func(out sink) error {
		more := true
		for i, f := range fs {
			if !more {
				break
			}
			err := f.run(sink{row: func(r []any) bool {
				n := make([]any, len(cols))
				if src != "" {
					n[0] = names[i]
				}
				for k, j := range maps[i] {
					n[j] = r[k]
				}
				more = out.row(n)
				return more
			}, done: func() {}})
			if err != nil {
				return err
			}
		}
		out.done()
		return nil
	}}
}

func (c *compiler) many(s *step, first *flow, from, to time.Time) (*flow, *Error) {
	var fs []*flow
	var names []string
	if first != nil {
		fs, names = append(fs, first), append(names, "")
	}
	src := ""
	if o := s.opts["withsource"]; o != nil {
		src = fmt.Sprint(o.v)
	}
	if s.kind == "*" || (s.op == "search" && len(s.q) == 0 && first == nil) {
		for _, n := range c.order {
			f, err := c.base(nil, n, s.at, from, to)
			if err != nil {
				return nil, err
			}
			fs, names = append(fs, f), append(names, n)
		}
	}
	for _, q := range s.q {
		var f *flow
		var err *Error
		if q.src == nil && len(q.steps) == 0 {
			f, err = c.base(q, q.table, q.at, from, to)
		} else {
			f, err = c.query(q)
		}
		if err != nil {
			return nil, err
		}
		fs, names = append(fs, f), append(names, q.table)
	}
	if s.op == "search" && first == nil {
		src = "$table"
	}
	return c.unionOf(fs, src, names), nil
}

func rows(cols []Col, rs [][]any) *flow {
	return &flow{cols, func(out sink) error {
		for _, r := range rs {
			if !out.row(r) {
				break
			}
		}
		out.done()
		return nil
	}}
}

func (c *compiler) source(q *query, from, to time.Time) (*flow, *Error) {
	s := q.src
	sc := &scope{c: c}
	switch s.op {
	case "union":
		return c.many(s, nil, from, to)
	case "search":
		f, err := c.many(s, nil, from, to)
		if err != nil {
			return nil, err
		}
		return c.step(q, f, &step{op: "search2", x: s.x, at: s.at})
	case "print":
		var r []any
		var cols []Col
		for i, x := range s.cols {
			v, err := sc.compile(x.x)
			if err != nil {
				return nil, err
			}
			n := x.name
			if n == "" {
				n = fmt.Sprintf("print_%d", i)
			}
			cols, r = append(cols, Col{n, v.typ}), append(r, v.f(nil))
		}
		return rows(cols, [][]any{r}), nil
	case "range":
		var v [3]any
		for i, x := range s.cols {
			y, err := sc.compile(x.x)
			if err != nil {
				return nil, err
			}
			v[i] = y.f(nil)
		}
		up := true
		if n, ok := toFloat(v[2]); !ok || n == 0 {
			return nil, c.p.errAt(s.at, "the step of a range can't be zero")
		} else {
			up = n > 0
		}
		var rs [][]any
		for x := v[0]; len(rs) < 100000; x = arith("+", x, v[2]) {
			d, ok := compare(x, v[1])
			if !ok || (up && d > 0) || (!up && d < 0) {
				break
			}
			rs = append(rs, []any{x})
		}
		return rows([]Col{{s.names[0], typeOf(v[0])}}, rs), nil
	}
	var cols []Col // datatable
	for i, n := range s.names {
		t := s.parts[i].typ
		if t == "int" {
			t = "long"
		} else if t == "double" {
			t = "real"
		}
		cols = append(cols, Col{n, t})
	}
	if len(cols) == 0 || len(s.cols)%len(cols) != 0 {
		return nil, c.p.errAt(s.at, "the number of values doesn't fit the %d columns", len(cols))
	}
	var rs [][]any
	for i := 0; i < len(s.cols); i += len(cols) {
		r := make([]any, len(cols))
		for j := range cols {
			v, err := sc.compile(s.cols[i+j].x)
			if err != nil {
				return nil, err
			}
			if r[j] = v.f(nil); cols[j].Type == "datetime" {
				if t, ok := toTime(r[j]); ok {
					r[j] = t
				}
			}
		}
		rs = append(rs, r)
	}
	return rows(cols, rs), nil
}

// nameOf gives a column the name Kusto would.
func nameOf(n *node, i int) string {
	switch n.op {
	case "col":
		return n.s
	case "idx":
		if k, ok := n.kids[1].v.(string); ok {
			return nameOf(n.kids[0], i) + "_" + k
		}
	case "call":
		if isAgg(n.s) {
			if len(n.kids) > 0 && n.s != "countif" && n.s != "count" {
				if n.s == "arg_max" || n.s == "arg_min" || n.s == "take_any" || n.s == "any" {
					return nameOf(n.kids[0], i)
				}
				if s := nameOf(n.kids[0], -1); s != "" {
					return n.s + "_" + s
				}
			}
			return n.s + "_"
		}
		if len(n.kids) > 0 && (n.s == "bin" || n.s == "floor" || strings.HasPrefix(n.s, "to") || strings.HasPrefix(n.s, "startof")) {
			return nameOf(n.kids[0], i)
		}
	}
	if i < 0 {
		return ""
	}
	return fmt.Sprintf("Column%d", i+1)
}

func unique(cols []Col, name string) string {
	n, k := name, 0
	for i := 0; i < len(cols); i++ {
		if cols[i].Name == n {
			k++
			n, i = fmt.Sprintf("%s%d", name, k), -1
		}
	}
	return n
}

func (c *compiler) step(q *query, in *flow, s *step) (*flow, *Error) {
	sc := &scope{c: c, cols: in.cols}
	missing := func(n string, at int) *Error {
		if h := closest(n, colNames(in.cols)); h != "" {
			return c.p.errAt(at, "there is no column called %s. Did you mean %s?", n, h)
		}
		return c.p.errAt(at, "there is no column called %s here. There is: %s", n, strings.Join(colNames(in.cols), ", "))
	}
	each := func(cols []Col, f func(out sink) func(r []any) bool) *flow {
		return &flow{cols, func(out sink) error { return in.run(sink{f(out), out.done}) }}
	}
	pickCols := func(idx []int) *flow {
		cols := make([]Col, len(idx))
		for i, j := range idx {
			cols[i] = in.cols[j]
		}
		return each(cols, func(out sink) func(r []any) bool {
			return func(r []any) bool {
				n := make([]any, len(idx))
				for i, j := range idx {
					n[i] = r[j]
				}
				return out.row(n)
			}
		})
	}
	match := func(pat string) func(string) bool {
		if strings.HasSuffix(pat, "*") {
			return func(n string) bool { return strings.HasPrefix(n, strings.TrimSuffix(pat, "*")) }
		}
		return func(n string) bool { return n == pat }
	}
	switch s.op {
	case "where", "search", "search2":
		sc.any = s.op != "where"
		v, err := sc.compile(s.x)
		if err != nil {
			return nil, err
		}
		if sc.any {
			v = sc.anywhere(s.x, v)
		}
		if v.typ != "" && v.typ != "bool" {
			if s.x.op == "lit" {
				return nil, c.p.errAt(s.x.at, "where needs a question about a column, such as where Account == \"admin\". To look for a text everywhere, use search \"text\"")
			}
			return nil, c.p.errAt(s.x.at, "where needs something that is true or false, such as EventID == 4625")
		}
		return each(in.cols, func(out sink) func(r []any) bool {
			return func(r []any) bool {
				if truth(v.f(r)) {
					return out.row(r)
				}
				return true
			}
		}), nil
	case "project", "extend":
		type item struct {
			at int
			v  val
		}
		cols := []Col{}
		if s.op == "extend" {
			cols = append(cols, in.cols...)
		}
		var items []item
		for i, x := range s.cols {
			v, err := sc.compile(x.x)
			if err != nil {
				return nil, err
			}
			n := x.name
			if n == "" {
				n = nameOf(x.x, i)
			}
			at := -1
			if s.op == "extend" {
				for j := range cols {
					if cols[j].Name == n {
						at = j
					}
				}
			} else if n != unique(cols, n) {
				return nil, c.p.errAt(x.x.at, "there are two columns called %s. Give one another name: Other = %s", n, n)
			}
			if at < 0 {
				at = len(cols)
				cols = append(cols, Col{n, v.typ})
			}
			cols[at] = Col{n, v.typ}
			items = append(items, item{at, v})
		}
		keep := 0
		if s.op == "extend" {
			keep = len(in.cols)
		}
		return each(cols, func(out sink) func(r []any) bool {
			return func(r []any) bool {
				n := make([]any, len(cols))
				copy(n[:keep], r)
				for _, it := range items {
					n[it.at] = it.v.f(r)
				}
				return out.row(n)
			}
		}), nil
	case "project-rename":
		cols := append([]Col{}, in.cols...)
		for _, x := range s.cols {
			i := -1
			if x.x.op == "col" {
				i = sc.find(x.x.s)
			}
			if i < 0 || x.name == "" {
				return nil, c.p.errAt(x.x.at, "write New = Old, with an existing column on the right")
			}
			cols[i].Name = x.name
		}
		return &flow{cols, in.run}, nil
	case "project-away", "project-keep", "project-reorder":
		hit := map[int]bool{}
		var order []int
		for i, pat := range s.names {
			m, found := match(pat), false
			for j, col := range in.cols {
				if m(col.Name) {
					found = true
					if !hit[j] {
						hit[j] = true
						order = append(order, j)
					}
				}
			}
			if !found && !strings.HasSuffix(pat, "*") {
				return nil, missing(pat, s.cols[i].x.at)
			}
		}
		var idx []int
		if s.op == "project-reorder" {
			idx = order
		}
		for j := range in.cols {
			if hit[j] == (s.op == "project-keep") {
				idx = append(idx, j)
			}
		}
		return pickCols(idx), nil
	case "distinct":
		idx := []int{}
		k := 0
		for _, n := range s.names {
			if n == "*" {
				for j := range in.cols {
					idx = append(idx, j)
				}
				continue
			}
			j := sc.find(n)
			if j < 0 {
				return nil, missing(n, s.cols[k].x.at)
			}
			k++
			idx = append(idx, j)
		}
		f := pickCols(idx)
		return &flow{f.cols, func(out sink) error {
			seen := map[string]bool{}
			return f.run(sink{func(r []any) bool {
				var b []byte
				for _, v := range r {
					b = keyOf(b, v)
				}
				if seen[string(b)] {
					return true
				}
				seen[string(b)] = true
				return !c.full(q, len(seen)) && out.row(r)
			}, out.done})
		}}, nil
	case "take", "top":
		v, err := sc.compile(s.n)
		if err != nil {
			return nil, err
		}
		n, ok := toInt(v.f(nil))
		if !v.fixed || !ok || n < 0 {
			return nil, c.p.errAt(s.n.at, "%s needs a number of rows", s.op)
		}
		if s.op == "top" {
			return c.sorted(q, in, sc, s, int(n))
		}
		return &flow{in.cols, func(out sink) error {
			left := n
			if left == 0 {
				out.done()
				return nil
			}
			return in.run(sink{func(r []any) bool {
				left--
				return out.row(r) && left > 0
			}, out.done})
		}}, nil
	case "sort":
		return c.sorted(q, in, sc, s, -1)
	case "count":
		return &flow{[]Col{{"Count", "long"}}, func(out sink) error {
			n := int64(0)
			return in.run(sink{func([]any) bool { n++; return true }, func() { out.row([]any{n}); out.done() }})
		}}, nil
	case "getschema":
		var rs [][]any
		for i, col := range in.cols {
			rs = append(rs, []any{col.Name, int64(i), col.Type})
		}
		return rows([]Col{{"ColumnName", "string"}, {"ColumnOrdinal", "long"}, {"ColumnType", "string"}}, rs), nil
	case "serialize":
		return in, nil
	case "render":
		c.render = &Render{Kind: strings.ToLower(s.kind)}
		if o := s.opts["title"]; o != nil {
			c.render.Title = fmt.Sprint(o.v)
		}
		switch c.render.Kind {
		case "table", "barchart", "columnchart", "linechart", "timechart", "areachart", "piechart", "card", "scatterchart", "stackedareachart":
		default:
			return nil, c.p.errAt(s.at, "render can draw a timechart, linechart, areachart, barchart, columnchart, piechart, card or table")
		}
		return in, nil
	case "summarize":
		return c.summarize(q, in, s)
	case "join":
		return c.join(q, in, s)
	case "union":
		return c.many(s, in, time.Time{}, time.Time{})
	case "parse", "parse-where":
		return c.parse(in, sc, s, each)
	case "mv-expand":
		cols := append([]Col{}, in.cols...)
		type item struct {
			at int
			v  val
		}
		var items []item
		for i, x := range s.cols {
			v, err := sc.compile(x.x)
			if err != nil {
				return nil, err
			}
			n := x.name
			if n == "" {
				n = nameOf(x.x, i)
			}
			at := sc.find(n)
			if at < 0 {
				at = len(cols)
				cols = append(cols, Col{})
			}
			cols[at] = Col{n, ""}
			items = append(items, item{at, v})
		}
		conv := funcs["to"+s.kind].f
		return each(cols, func(out sink) func(r []any) bool {
			return func(r []any) bool {
				lists, long := make([][]any, len(items)), 1
				for i, it := range items {
					switch x := it.v.f(r).(type) {
					case []any:
						lists[i] = x
					case map[string]any:
						for _, k := range sorted(funcs["bag_keys"].f([]any{x}), false).([]any) {
							lists[i] = append(lists[i], map[string]any{k.(string): x[k.(string)]})
						}
					case nil:
					default:
						lists[i] = []any{x}
					}
					long = max(long, len(lists[i]))
				}
				for k := 0; k < long; k++ {
					n := make([]any, len(cols))
					copy(n, r)
					for i, it := range items {
						n[it.at] = nil
						if k < len(lists[i]) {
							if n[it.at] = lists[i][k]; conv != nil {
								n[it.at] = conv([]any{n[it.at]})
							}
						}
					}
					if !out.row(n) {
						return false
					}
				}
				return true
			}
		}), nil
	}
	return nil, c.p.errAt(s.at, "the step %s can't be used here", s.op)
}

func (c *compiler) sorted(q *query, in *flow, sc *scope, s *step, top int) (*flow, *Error) {
	ks := make([]val, len(s.by))
	for i, b := range s.by {
		v, err := sc.compile(b.x)
		if err != nil {
			return nil, err
		}
		ks[i] = v
	}
	type held struct{ keys, row []any }
	less := func(a, b held) bool {
		for i, by := range s.by {
			x, y := a.keys[i], b.keys[i]
			if x == nil || y == nil {
				if (x == nil) == (y == nil) {
					continue
				}
				first := !by.desc // empty ones come first going up, last going down
				if by.null != "" {
					first = by.null == "first"
				}
				return (x == nil) == first
			}
			if n, _ := compare(x, y); n != 0 {
				return n < 0 != by.desc
			}
		}
		return false
	}
	return &flow{in.cols, func(out sink) error {
		var all []held
		cut := func() {
			sort.SliceStable(all, func(i, j int) bool { return less(all[i], all[j]) })
			if top >= 0 && len(all) > top {
				all = all[:top:top]
			}
		}
		return in.run(sink{func(r []any) bool {
			h := held{make([]any, len(ks)), r}
			for i, k := range ks {
				h.keys[i] = k.f(r)
			}
			all = append(all, h)
			if top >= 0 && len(all) >= 2*top+1000 {
				cut()
			}
			return !c.full(q, len(all))
		}, func() {
			cut()
			for _, h := range all {
				if !out.row(h.row) {
					break
				}
			}
			out.done()
		}})
	}}, nil
}

// ---- summarize -----------------------------------------------------------------

type agg interface {
	add(r []any)
	get() any
}

type aggs struct {
	by    bool // reading the columns after by, where aggregates make no sense
	in    *scope
	make  []func() agg
	base  int // where their results start in the row
	extra []Col
}

type aggDef struct {
	args int
	typ  string
	mk   func(a []val) agg
}

type counter struct {
	n    int64
	cond fn
}

func (c *counter) add(r []any) {
	if c.cond == nil || truth(c.cond(r)) {
		c.n++
	}
}
func (c *counter) get() any { return c.n }

type fold struct {
	f    fn
	cond fn
	step func(v any)
	end  func() any
}

func (f *fold) add(r []any) {
	if f.cond == nil || truth(f.cond(r)) {
		if v := f.f(r); v != nil {
			f.step(v)
		}
	}
}
func (f *fold) get() any { return f.end() }

func folder(cond int, mk func(a []val) (func(any), func() any)) func(a []val) agg {
	return func(a []val) agg {
		s, e := mk(a)
		f := &fold{f: a[0].f, step: s, end: e}
		if cond > 0 {
			f.cond = a[cond].f
		}
		return f
	}
}

func sum(a []val) (func(any), func() any) {
	var t any = int64(0)
	return func(v any) {
		if d, ok := v.(time.Duration); ok && t == int64(0) {
			t = d
		} else if n := arith("+", t, v); n != nil {
			t = n
		}
	}, func() any { return t }
}
func avg(a []val) (func(any), func() any) {
	s, get := sum(a)
	n := 0.0
	return func(v any) { s(v); n++ }, func() any { return arith("/", get(), n) }
}
func extreme(want int) func(a []val) (func(any), func() any) {
	return func([]val) (func(any), func() any) {
		var b any
		return func(v any) {
			if c, ok := compare(v, b); b == nil || ok && c == want {
				b = v
			}
		}, func() any { return b }
	}
}
func distinct(a []val) (func(any), func() any) {
	m := map[string]bool{}
	return func(v any) { m[string(keyOf(nil, v))] = true }, func() any { return int64(len(m)) }
}
func list(set bool) func(a []val) (func(any), func() any) {
	return func(a []val) (func(any), func() any) {
		l, m, most := []any{}, map[string]bool{}, int64(1000)
		if len(a) > 1 && a[1].fixed {
			most, _ = toInt(a[1].f(nil))
		}
		return func(v any) {
			if int64(len(l)) >= most || v == "" && set {
				return
			}
			if set {
				k := string(keyOf(nil, v))
				if m[k] {
					return
				}
				m[k] = true
			}
			l = append(l, v)
		}, func() any { return l }
	}
}
func spread(variance bool) func(a []val) (func(any), func() any) {
	return func([]val) (func(any), func() any) {
		n, m, s := 0.0, 0.0, 0.0
		return func(v any) {
				x, ok := toFloat(v)
				if ok {
					n++
					d := x - m
					m += d / n
					s += d * (x - m)
				}
			}, func() any {
				if n < 2 {
					return 0.0
				}
				if variance {
					return s / (n - 1)
				}
				return math.Sqrt(s / (n - 1))
			}
	}
}
func percentile(a []val) (func(any), func() any) {
	var l []any
	return func(v any) {
			if len(l) < 200000 {
				l = append(l, v)
			} else {
				l[rand.Intn(len(l))] = v
			}
		}, func() any {
			p, _ := toFloat(a[1].f(nil))
			if len(l) == 0 {
				return nil
			}
			o := sorted(l, false).([]any)
			return o[max(0, min(len(o)-1, int(math.Ceil(p/100*float64(len(o))))-1))]
		}
}

var aggregates = map[string]aggDef{
	"count": {0, "long", func(a []val) agg { return &counter{} }}, "countif": {1, "long", func(a []val) agg { return &counter{cond: a[0].f} }},
	"sum": {1, "1", folder(0, sum)}, "sumif": {2, "1", folder(1, sum)}, "avg": {1, "", folder(0, avg)}, "avgif": {2, "", folder(1, avg)},
	"min": {1, "1", folder(0, extreme(-1))}, "minif": {2, "1", folder(1, extreme(-1))}, "max": {1, "1", folder(0, extreme(1))}, "maxif": {2, "1", folder(1, extreme(1))},
	"dcount": {1, "long", folder(0, distinct)}, "dcountif": {2, "long", folder(1, distinct)}, "count_distinct": {1, "long", folder(0, distinct)},
	"make_set": {1, "dynamic", folder(0, list(true))}, "makeset": {1, "dynamic", folder(0, list(true))}, "make_list": {1, "dynamic", folder(0, list(false))}, "makelist": {1, "dynamic", folder(0, list(false))},
	"stdev": {1, "real", folder(0, spread(false))}, "variance": {1, "real", folder(0, spread(true))}, "percentile": {2, "1", folder(0, percentile)},
	"arg_max": {1, "", nil}, "arg_min": {1, "", nil}, "take_any": {1, "", nil}, "any": {1, "", nil},
}

func isAgg(n string) bool { _, ok := aggregates[n]; return ok }

func (g *aggs) add(s *scope, n *node) (val, *Error) {
	d := aggregates[n.s]
	most := d.args
	if n.s == "dcount" || strings.HasPrefix(n.s, "make") {
		most++
	}
	if len(n.kids) < d.args || (len(n.kids) > most && d.mk != nil) {
		return val{}, s.c.p.errAt(n.at, "%s() needs %d value(s), not %d", n.s, d.args, len(n.kids))
	}
	if d.mk == nil {
		return val{}, s.c.p.errAt(n.at, "%s() has to stand on its own after summarize", n.s)
	}
	args := make([]val, len(n.kids))
	for i, k := range n.kids {
		v, err := g.in.compile(k)
		if err != nil {
			return v, err
		}
		args[i] = v
	}
	typ := d.typ
	if typ == "1" {
		typ = args[0].typ
	}
	i := g.base + len(g.make)
	g.make = append(g.make, func() agg { return d.mk(args) })
	return val{func(r []any) any { return r[i] }, typ, false}, nil
}

// extremeRow keeps the whole row that has the largest or smallest value.
type extremeRow struct {
	key  fn
	want int
	best any
	row  []any
}

func (e *extremeRow) add(r []any) {
	if e.key == nil {
		if e.row == nil {
			e.row = r
		}
		return
	}
	v := e.key(r)
	if c, ok := compare(v, e.best); e.best == nil && v != nil || ok && c == e.want {
		e.best, e.row = v, r
	} else if e.row == nil {
		e.row = r
	}
}
func (e *extremeRow) get() any { return e.row }

func (c *compiler) summarize(q *query, in *flow, s *step) (*flow, *Error) {
	inner := &scope{c: c, cols: in.cols, aggs: &aggs{by: true}}
	var cols []Col
	var by []val
	for i, b := range s.by {
		v, err := inner.compile(b.x)
		if err != nil {
			return nil, err
		}
		n := b.name
		if n == "" {
			n = nameOf(b.x, i)
		}
		cols, by = append(cols, Col{unique(cols, n), v.typ}), append(by, v)
	}
	nb := len(by)
	plain := &scope{c: c, cols: in.cols}
	g := &aggs{in: plain, base: nb}
	outer := &scope{c: c, cols: in.cols, aggs: g}
	var outs []fn
	taken := func(n string) string { return unique(cols, n) }
	for i, x := range s.cols {
		if x.x.op == "call" && isAgg(x.x.s) && aggregates[x.x.s].mk == nil { // arg_max(a, *)
			want, pickAny := 1, x.x.s == "any" || x.x.s == "take_any"
			if x.x.s == "arg_min" {
				want = -1
			}
			if len(x.x.kids) == 0 || (!pickAny && len(x.x.kids) < 2) {
				return nil, c.p.errAt(x.x.at, "%s() needs what to compare and what to show: %s(TimeGenerated, *)", x.x.s, x.x.s)
			}
			slot := nb + len(g.make)
			var key val
			show := x.x.kids
			if !pickAny {
				var err *Error
				if key, err = plain.compile(x.x.kids[0]); err != nil {
					return nil, err
				}
			}
			g.make = append(g.make, func() agg { return &extremeRow{key: key.f, want: want} })
			for j, k := range show {
				if k.op == "star" {
					for m, col := range in.cols {
						dup := false
						for _, have := range cols {
							dup = dup || have.Name == col.Name
						}
						if !dup {
							cols = append(cols, col)
							outs = append(outs, func(r []any) any { return r[slot].([]any)[m] })
						}
					}
					continue
				}
				v, err := plain.compile(k)
				if err != nil {
					return nil, err
				}
				n := nameOf(k, j)
				if j == 0 && x.name != "" {
					n = x.name
				}
				cols = append(cols, Col{taken(n), v.typ})
				outs = append(outs, func(r []any) any { return v.f(r[slot].([]any)) })
			}
			continue
		}
		v, err := outer.compile(x.x)
		if err != nil {
			return nil, err
		}
		n := x.name
		if n == "" {
			n = nameOf(x.x, i)
		}
		cols, outs = append(cols, Col{taken(n), v.typ}), append(outs, v.f)
	}
	type group struct {
		keys []any
		a    []agg
	}
	return &flow{cols, func(out sink) error {
		groups := map[string]*group{}
		var order []*group
		fresh := func(keys []any) *group {
			gr := &group{keys: keys, a: make([]agg, len(g.make))}
			for i, m := range g.make {
				gr.a[i] = m()
			}
			order = append(order, gr)
			return gr
		}
		var one *group
		if nb == 0 {
			one = fresh(nil)
		}
		seen, buf := false, []byte(nil)
		return in.run(sink{func(r []any) bool {
			seen = true
			gr := one
			if gr == nil {
				keys := make([]any, nb)
				buf = buf[:0]
				for i, b := range by {
					keys[i] = b.f(r)
					buf = keyOf(buf, keys[i])
				}
				if gr = groups[string(buf)]; gr == nil {
					gr = fresh(keys)
					groups[string(buf)] = gr
				}
			}
			for _, a := range gr.a {
				a.add(r)
			}
			return !c.full(q, len(groups))
		}, func() {
			for _, gr := range order {
				if one != nil && !seen {
					for _, a := range gr.a {
						if _, ok := a.(*extremeRow); ok { // nothing to show
							out.done()
							return
						}
					}
				}
				r := make([]any, nb+len(gr.a))
				copy(r, gr.keys)
				for i, a := range gr.a {
					r[nb+i] = a.get()
				}
				n := make([]any, 0, len(cols))
				n = append(n, gr.keys...)
				for _, f := range outs {
					n = append(n, f(r))
				}
				if !out.row(n) {
					break
				}
			}
			out.done()
		}})
	}}, nil
}

// ---- join, parse ---------------------------------------------------------------

func (c *compiler) join(q *query, in *flow, s *step) (*flow, *Error) {
	var right *flow
	var err *Error
	if r := s.q[0]; r.src == nil && len(r.steps) == 0 {
		right, err = c.base(r, r.table, r.at, time.Time{}, time.Time{})
	} else {
		right, err = c.query(r)
	}
	if err != nil {
		return nil, err
	}
	var lk, rk []int
	find := func(cols []Col, n string, at int, side string) (int, *Error) {
		for i, col := range cols {
			if col.Name == n {
				return i, nil
			}
		}
		if h := closest(n, colNames(cols)); h != "" {
			return 0, c.p.errAt(at, "the %s table has no column called %s. Did you mean %s?", side, n, h)
		}
		return 0, c.p.errAt(at, "the %s table has no column called %s", side, n)
	}
	for _, b := range s.by {
		l, r := "", ""
		if b.x.op == "col" {
			l, r = b.x.s, b.x.s
		} else if b.x.op == "bin" && b.x.s == "==" {
			for _, k := range b.x.kids {
				if k.op == "idx" && k.kids[0].op == "col" {
					n, _ := k.kids[1].v.(string)
					if k.kids[0].s == "$left" {
						l = n
					} else if k.kids[0].s == "$right" {
						r = n
					}
				}
			}
		}
		if l == "" || r == "" {
			return nil, c.p.errAt(b.x.at, "write on Column, or on $left.One == $right.Other")
		}
		i, e := find(in.cols, l, b.x.at, "left")
		if e != nil {
			return nil, e
		}
		j, e := find(right.cols, r, b.x.at, "right")
		if e != nil {
			return nil, e
		}
		lk, rk = append(lk, i), append(rk, j)
	}
	key := func(r []any, k []int) string {
		var b []byte
		for _, i := range k {
			b = keyOf(b, r[i])
		}
		return string(b)
	}
	cols := append([]Col{}, in.cols...)
	kind := s.kind
	switch kind {
	case "rightsemi", "rightanti":
		cols = right.cols
	case "leftanti", "anti", "leftantisemi", "leftsemi":
	case "inner", "innerunique", "leftouter", "rightouter", "fullouter":
		for _, col := range right.cols {
			cols = append(cols, Col{unique(cols, col.Name), col.Type})
		}
	default:
		return nil, c.p.errAt(s.at, "there is no kind of join called %s. There is: inner, leftouter, rightouter, fullouter, leftanti, leftsemi", kind)
	}
	nl := len(in.cols)
	return &flow{cols, func(out sink) error {
		type bucket struct {
			rows [][]any
			hit  bool
		}
		table := map[string]*bucket{}
		var order []*bucket
		n := 0
		if err := right.run(sink{func(r []any) bool {
			k := key(r, rk)
			b := table[k]
			if b == nil {
				b = &bucket{}
				table[k] = b
				order = append(order, b)
			}
			b.rows = append(b.rows, r)
			n++
			return !c.full(q, n)
		}, func() {}}); err != nil {
			return err
		}
		both := func(l, r []any) []any {
			x := make([]any, len(cols))
			copy(x, l)
			copy(x[nl:], r)
			return x
		}
		seen := map[string]bool{}
		return in.run(sink{func(l []any) bool {
			k := key(l, lk)
			b := table[k]
			switch kind {
			case "leftanti", "anti", "leftantisemi":
				return b != nil || out.row(l)
			case "leftsemi":
				return b == nil || out.row(l)
			case "innerunique": // one row of the left for every key, as Kusto does
				if seen[k] {
					return true
				}
				seen[k] = b != nil
			}
			if b == nil {
				if kind == "leftouter" || kind == "fullouter" {
					return out.row(both(l, nil))
				}
				return true
			}
			b.hit = true
			if strings.HasPrefix(kind, "right") && kind != "rightouter" {
				return true
			}
			for _, r := range b.rows {
				if !out.row(both(l, r)) {
					return false
				}
			}
			return true
		}, func() {
			for _, b := range order {
				if b.hit != (kind == "rightsemi") || !(kind == "rightsemi" || kind == "rightanti" || kind == "rightouter" || kind == "fullouter") {
					continue
				}
				for _, r := range b.rows {
					if kind == "rightouter" || kind == "fullouter" {
						r = both(nil, r)
					}
					if !out.row(r) {
						out.done()
						return
					}
				}
			}
			out.done()
		}})
	}}, nil
}

func (c *compiler) parse(in *flow, sc *scope, s *step, each func([]Col, func(sink) func([]any) bool) *flow) (*flow, *Error) {
	v, err := sc.compile(s.x)
	if err != nil {
		return nil, err
	}
	cols := append([]Col{}, in.cols...)
	at := map[int]int{}
	for i, p := range s.parts {
		if p.col == "" {
			continue
		}
		j := sc.find(p.col)
		if j < 0 {
			j = len(cols)
			cols = append(cols, Col{})
		}
		t := map[string]string{"int": "long", "double": "real"}[p.typ]
		if t == "" {
			t = p.typ
		}
		cols[j] = Col{p.col, t}
		at[i] = j
	}
	return each(cols, func(out sink) func(r []any) bool {
		return func(r []any) bool {
			n := make([]any, len(cols))
			copy(n, r)
			t, ok := toStr(v.f(r)), true
			pending := -1 // the column still waiting to hear where it ends
			free := false
			fill := func(x string) {
				if pending >= 0 {
					switch cols[at[pending]].Type {
					case "long":
						n[at[pending]] = funcs["tolong"].f([]any{x})
					case "real":
						n[at[pending]] = funcs["toreal"].f([]any{x})
					case "datetime":
						n[at[pending]] = funcs["todatetime"].f([]any{x})
					default:
						n[at[pending]] = x
					}
					pending = -1
				}
			}
			for i, p := range s.parts {
				switch {
				case p.star:
					free = true
				case p.col != "":
					pending = i
				default:
					j := strings.Index(t, p.text)
					if j < 0 || (j > 0 && pending < 0 && !free) {
						ok = false
					}
					if ok {
						fill(t[:j])
						t, free = t[j+len(p.text):], false
					}
				}
				if !ok {
					break
				}
			}
			if ok {
				fill(t)
			} else {
				for _, j := range at {
					if n[j] = nil; cols[j].Type == "string" {
						n[j] = ""
					}
				}
				if s.op == "parse-where" {
					return true
				}
			}
			return out.row(n)
		}
	}), nil
}

package kql

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Values are nil, bool, int64, float64, string, time.Time, time.Duration, and
// for "dynamic" columns []any and map[string]any.

func typeOf(v any) string {
	switch v.(type) {
	case bool:
		return "bool"
	case int64:
		return "long"
	case float64:
		return "real"
	case string:
		return "string"
	case time.Time:
		return "datetime"
	case time.Duration:
		return "timespan"
	case []any, map[string]any:
		return "dynamic"
	}
	return ""
}

func isNumber(t string) bool { return t == "long" || t == "real" || t == "int" }

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case time.Duration:
		return x.Seconds(), true
	}
	return 0, false
}

func toInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case string:
		s := strings.TrimSpace(x)
		if n, err := strconv.ParseInt(s, 0, 64); err == nil {
			return n, true
		}
	}
	f, ok := toFloat(v)
	if !ok || math.Abs(f) > 9e18 {
		return 0, false
	}
	return int64(f), true
}

var layouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"}

func toTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x, true
	case string:
		for _, l := range layouts {
			if t, err := time.ParseInLocation(l, strings.TrimSpace(x), time.UTC); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func toSpan(v any) (time.Duration, bool) {
	switch x := v.(type) {
	case time.Duration:
		return x, true
	case string:
		s := strings.TrimSpace(x)
		i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if i > 0 {
			if u, ok := spans[s[i:]]; ok {
				if f, err := strconv.ParseFloat(s[:i], 64); err == nil {
					return time.Duration(f * float64(u)), true
				}
			}
		}
		neg := strings.HasPrefix(s, "-")
		p := strings.Split(strings.TrimPrefix(s, "-"), ":")
		if len(p) == 3 || len(p) == 2 {
			days := 0.0
			if d, h, ok := strings.Cut(p[0], "."); ok {
				days, _ = strconv.ParseFloat(d, 64)
				p[0] = h
			}
			tot := days * 86400
			for j, m := range []float64{3600, 60, 1}[:len(p)] {
				f, err := strconv.ParseFloat(p[j], 64)
				if err != nil {
					return 0, false
				}
				tot += f * m
			}
			if neg {
				tot = -tot
			}
			return time.Duration(tot * 1e9), true
		}
	}
	return 0, false
}

func toStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case time.Time:
		return x.UTC().Format("2006-01-02T15:04:05.0000000Z")
	case time.Duration:
		return spanString(x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func spanString(d time.Duration) string {
	s := ""
	if d < 0 {
		s, d = "-", -d
	}
	if n := d / (24 * time.Hour); n > 0 {
		s += strconv.Itoa(int(n)) + "."
		d %= 24 * time.Hour
	}
	s += fmt.Sprintf("%02d:%02d:%02d", d/time.Hour, d/time.Minute%60, d/time.Second%60)
	if f := d % time.Second; f > 0 {
		s += fmt.Sprintf(".%07d", f/100)
	}
	return s
}

// parseJSON reads JSON into plain values, with whole numbers as int64.
func parseJSON(s string) any {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	return plain(v)
}

func plain(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = plain(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = plain(x[k])
		}
	}
	return v
}

// compare puts two values in order. ok is false when they can't be compared.
func compare(a, b any) (int, bool) {
	if a == nil || b == nil {
		return 0, false
	}
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y), true
		}
		if t, ok := b.(time.Time); ok {
			if u, ok := toTime(x); ok {
				return u.Compare(t), true
			}
		}
		return 0, false
	case time.Time:
		if y, ok := toTime(b); ok {
			return x.Compare(y), true
		}
		return 0, false
	case time.Duration:
		if y, ok := toSpan(b); ok {
			return cmpNum(x, y), true
		}
		return 0, false
	case int64:
		if y, ok := b.(int64); ok {
			return cmpNum(x, y), true
		}
	case []any, map[string]any:
		return strings.Compare(toStr(a), toStr(b)), true
	}
	if _, s := b.(string); s {
		return 0, false
	}
	x, ok1 := toFloat(a)
	y, ok2 := toFloat(b)
	return cmpNum(x, y), ok1 && ok2
}

func cmpNum[T int64 | float64 | time.Duration](x, y T) int {
	if x < y {
		return -1
	} else if x > y {
		return 1
	}
	return 0
}

// keyOf writes a value so that equal values give equal text, for grouping.
func keyOf(b []byte, v any) []byte {
	switch x := v.(type) {
	case nil:
		return append(b, 0, 'n')
	case string:
		b = append(b, 's')
		b = strconv.AppendInt(b, int64(len(x)), 10)
		return append(append(b, ':'), x...)
	case int64:
		return strconv.AppendInt(append(b, 0, 'i'), x, 10)
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.AppendInt(append(b, 0, 'i'), int64(x), 10)
		}
		return strconv.AppendFloat(append(b, 0, 'f'), x, 'g', -1, 64)
	case time.Time:
		return strconv.AppendInt(append(b, 0, 't'), x.UnixNano(), 10)
	case time.Duration:
		return strconv.AppendInt(append(b, 0, 'd'), int64(x), 10)
	case bool:
		return strconv.AppendBool(append(b, 0, 'b'), x)
	}
	return append(append(b, 0, 'j'), toStr(v)...)
}

func truth(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	}
	return false
}

func letter(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// hasWord: is the word in the text as a whole word (or its start or end)?
func hasWord(text, word string, start, end bool) bool {
	if word == "" {
		return true
	}
	for i := 0; ; {
		j := strings.Index(text[i:], word)
		if j < 0 {
			return false
		}
		j += i
		e := j + len(word)
		if (!start || j == 0 || !letter(text[j-1]) || !letter(word[0])) && (!end || e == len(text) || !letter(text[e]) || !letter(word[len(word)-1])) {
			return true
		}
		i = j + 1
	}
}

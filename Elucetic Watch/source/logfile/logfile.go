// Package logfile follows log files that programs write themselves, such as those of a
// web server or the audit log of a cloud service, and takes their lines apart. Watch
// uses it for this PC and the agent for other computers. It only reads.
package logfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Place is how far a file has been read. ID is of its beginning: another beginning is another file.
type Place struct {
	ID   uint64 `json:"id"`
	Off  int64  `json:"off"`
	Head string `json:"head,omitempty"` // the "#Fields:" line of an IIS log
}

type Line struct {
	File string
	Text string
	T    time.Time         // zero: not known
	Kind string            // web, aws, azure-..., or text
	F    map[string]string // the parts
}

const (
	perLook  = 4 << 20
	mostLine = 256 << 10
	mostGlob = 200
)

func firstBytes(f *os.File) uint64 {
	b := make([]byte, 200)
	n, _ := f.ReadAt(b, 0)
	if i := bytes.IndexByte(b[:n], '\n'); i >= 0 {
		n = i
	}
	h := fnv.New64a()
	_, _ = h.Write(b[:n])
	return h.Sum64() | 1
}

// Read gives what was added to the files since the places, which it returns moved on. A
// file that is there at the first look for a path is read from its end: its past isn't news.
func Read(globs []string, old map[string]Place) (places map[string]Place, out []Line, notes map[string]string) {
	places, notes = map[string]Place{}, map[string]string{}
	left := perLook
	for _, g := range globs {
		_, looked := old["glob:"+g]
		places["glob:"+g] = Place{}
		fs, err := filepath.Glob(g)
		if err != nil {
			notes[g] = "This isn't a path"
			continue
		}
		if len(fs) == 0 {
			if _, err := os.Lstat(filepath.Dir(g)); errors.Is(err, os.ErrPermission) {
				notes[g] = "It can't be opened: no permission"
			} else {
				notes[g] = "There is no such file now"
			}
			for p, v := range old { // it may come back after a restart of the program
				if ok, _ := filepath.Match(g, p); ok {
					places[p] = v
				}
			}
			continue
		}
		if len(fs) > mostGlob {
			sort.Slice(fs, func(i, j int) bool { return modTime(fs[i]).After(modTime(fs[j])) })
			fs = fs[:mostGlob]
		}
		for _, p := range fs {
			if _, done := places[p]; done || strings.HasSuffix(p, ".gz") || strings.HasSuffix(p, ".zip") {
				continue
			}
			pl, known := old[p]
			np, ls, err := one(p, pl, known, !looked, &left)
			if err != nil {
				notes[p] = "It can't be opened: " + why(err)
				if known {
					places[p] = pl
				}
				continue
			}
			places[p] = np
			out = append(out, ls...)
		}
	}
	return
}

func modTime(p string) time.Time {
	if st, err := os.Stat(p); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}

func why(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return "no permission"
	}
	return "Windows or Linux says no"
}

func one(p string, pl Place, known, first bool, left *int) (Place, []Line, error) {
	f, err := os.Open(p)
	if err != nil {
		return pl, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return pl, nil, err
	}
	if !st.Mode().IsRegular() {
		return pl, nil, errors.New("not a file")
	}
	if st.Size() == 0 {
		return Place{}, nil, nil
	}
	id := firstBytes(f)
	whole := strings.HasSuffix(p, ".json") // a document, written once
	switch {
	case !known && first && !whole:
		return Place{ID: id, Off: st.Size(), Head: header(f)}, nil, nil
	case !known || pl.ID != id || st.Size() < pl.Off:
		if pl.ID == 0 || pl.ID != id && pl.Off > 0 || st.Size() < pl.Off || !known {
			pl = Place{ID: id}
		}
	}
	if st.Size() == pl.Off || *left <= 0 {
		return pl, nil, nil
	}
	if whole {
		if st.Size() > 64<<20 {
			return Place{ID: id, Off: st.Size()}, nil, nil
		}
		b, err := io.ReadAll(io.LimitReader(f, 64<<20))
		if err != nil {
			return pl, nil, err
		}
		if ls, ok := document(p, b); ok {
			return Place{ID: id, Off: int64(len(b))}, ls, nil
		} // it holds a line for each: go on below
	}
	b := make([]byte, min(st.Size()-pl.Off, int64(*left)))
	n, err := f.ReadAt(b, pl.Off)
	if err != nil && !errors.Is(err, io.EOF) {
		return pl, nil, err
	}
	b = b[:n]
	end := bytes.LastIndexByte(b, '\n') + 1
	if end == 0 { // half a line; or one that never ends
		if n > mostLine {
			pl.Off += int64(n)
		}
		return pl, nil, nil
	}
	*left -= end
	pl.Off += int64(end)
	var out []Line
	for _, l := range bytes.Split(b[:end-1], []byte{'\n'}) {
		s := strings.ToValidUTF8(strings.TrimRight(string(l), "\r"), "\uFFFD")
		if s == "" || len(s) > mostLine {
			continue
		}
		if s[0] == '#' {
			if strings.HasPrefix(s, "#Fields:") {
				pl.Head = s
			}
			continue
		}
		x := Parse(s, pl.Head)
		x.File = p
		out = append(out, x)
	}
	return pl, out, nil
}

func header(f *os.File) string {
	b := make([]byte, 4096)
	n, _ := f.ReadAt(b, 0)
	for _, l := range strings.Split(string(b[:n]), "\n") {
		if strings.HasPrefix(l, "#Fields:") {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

// ---- taking lines apart ------------------------------------------------------------

var (
	reCombined = regexp.MustCompile(`^(\S+) \S+ (.+?) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?`)
	reRequest  = regexp.MustCompile(`^([A-Z]{2,20}) (\S.*?)(?: HTTP/[\d.]+)?$`)
)

// Parse says what a line is.
func Parse(s, head string) Line {
	l := Line{Text: s, Kind: "text"}
	if strings.HasPrefix(s, "{") {
		var m map[string]any
		d := json.NewDecoder(strings.NewReader(s))
		d.UseNumber()
		if d.Decode(&m) == nil {
			return fromJSON(m, s)
		}
	}
	if strings.HasPrefix(head, "#Fields: ") && len(strings.Fields(head)) > 1 {
		names, vals := strings.Fields(head)[1:], strings.Split(s, " ")
		if len(names) == len(vals) {
			f := map[string]string{}
			for i, n := range names {
				if v := vals[i]; v != "-" {
					f[n] = strings.ReplaceAll(v, "+", " ")
				}
			}
			if !slices.Contains(names, "cs-uri-stem") {
				l.F = f
				return l
			}
			full := vals[slices.Index(names, "cs-uri-stem")]
			if q := f["cs-uri-query"]; q != "" {
				full += "?" + q
			}
			if v := f["cs(User-Agent)"]; v != "" {
				f["cs-user-agent"] = v
			}
			if v := f["cs(Referer)"]; v != "" {
				f["cs-referer"] = v
			}
			f["cs-uri-query"], f["c-uri"], f["cs-uri"] = full, full, full
			l.Kind, l.F = "web", f
			l.T, _ = time.Parse("2006-01-02 15:04:05", f["date"]+" "+f["time"])
			return l
		}
	}
	if m := reCombined.FindStringSubmatch(s); m != nil {
		f := map[string]string{"c-ip": m[1], "sc-status": m[5]}
		if m[2] != "-" {
			f["cs-username"] = m[2]
		}
		if r := reRequest.FindStringSubmatch(unslash(m[4])); r != nil {
			stem, _, _ := strings.Cut(r[2], "?")
			f["cs-method"], f["cs-uri-stem"], f["cs-uri-query"], f["c-uri"], f["cs-uri"] = r[1], stem, r[2], r[2], r[2]
		} else {
			f["cs-uri-query"] = unslash(m[4])
		}
		if m[7] != "" && m[7] != "-" {
			f["cs-referer"] = unslash(m[7])
		}
		if m[8] != "" && m[8] != "-" {
			f["cs-user-agent"] = unslash(m[8])
		}
		l.Kind, l.F = "web", f
		l.T, _ = time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	}
	return l
}

var reSlash = regexp.MustCompile(`\\(x[0-9a-fA-F]{2}|.)`)

// unslash turns \x22 and \" back into what the visitor sent.
func unslash(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return strings.ToValidUTF8(reSlash.ReplaceAllStringFunc(s, func(m string) string {
		if m[1] == 'x' && len(m) == 4 {
			n, _ := strconv.ParseUint(m[2:], 16, 8)
			return string([]byte{byte(n)})
		}
		return m[1:]
	}), "\uFFFD")
}

// document reads a file that is one piece of JSON: {"Records":[...]} as AWS writes it, or a list.
func document(p string, b []byte) (out []Line, ok bool) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil, false
	}
	if m, isMap := v.(map[string]any); isMap {
		for _, k := range []string{"Records", "records", "value"} {
			if l, isList := m[k].([]any); isList {
				v = l
			}
		}
	}
	l, isList := v.([]any)
	if !isList {
		if _, err := d.Token(); !errors.Is(err, io.EOF) { // more documents follow: one on each line
			return nil, false
		}
		l = []any{v}
	}
	for _, x := range l {
		if m, isMap := x.(map[string]any); isMap && len(out) < 100000 {
			s, _ := json.Marshal(m)
			y := fromJSON(m, string(s))
			y.File = p
			out = append(out, y)
		}
	}
	return out, true
}

func fromJSON(m map[string]any, s string) Line {
	f := map[string]string{}
	flat(f, "", m, 0)
	l := Line{Text: s, Kind: "json", F: f}
	has := func(ks ...string) bool {
		for _, k := range ks {
			if f[k] == "" {
				return false
			}
		}
		return true
	}
	at := ""
	switch {
	case has("eventSource", "eventName", "awsRegion"):
		l.Kind, at = "aws", f["eventTime"]
	case has("riskEventType"):
		l.Kind, at = "azure-risk", f["activityDateTime"]
	case has("Operation", "Workload") || has("Operation", "RecordType"):
		l.Kind, at = "m365", f["CreationTime"]
		if at != "" && !strings.HasSuffix(at, "Z") {
			at += "Z"
		}
	case has("protoPayload.methodName"):
		l.Kind, at = "gcp", f["timestamp"]
		f["gcp.audit.method_name"] = f["protoPayload.methodName"]
		for k, v := range f {
			if strings.HasPrefix(k, "protoPayload.") {
				f["data."+k] = v
			}
		}
	case has("eventType", "actor.alternateId"):
		l.Kind, at = "okta", f["published"]
	case has("auditType.action"):
		l.Kind, at = "bitbucket", f["timestamp"]
	case has("action", "actor", "org"):
		l.Kind = "github"
	case has("operationName", "category") || has("operationName", "properties") || has("activityDisplayName") || has("userPrincipalName", "createdDateTime"):
		c := strings.ToLower(f["category"])
		switch {
		case strings.Contains(c, "signin") || has("userPrincipalName", "createdDateTime"):
			l.Kind = "azure-signin"
			for _, k := range []string{"userAgent", "authenticationRequirement", "riskState", "deviceDetail", "resultType", "resultDescription"} { // exports put them one level down
				if f[k] == "" {
					f[k] = f["properties."+k]
				}
			}
			if f["resultType"] == "" {
				f["resultType"] = f["status.errorCode"]
			}
		case strings.Contains(c, "audit") || has("activityDisplayName"):
			l.Kind = "azure-audit"
			if f["operationName"] == "" {
				f["operationName"] = f["activityDisplayName"]
			}
			if f["properties.message"] == "" {
				f["properties.message"] = f["operationName"]
			}
		default:
			l.Kind = "azure-activity"
		}
		at = f["time"]
		for _, k := range []string{"createdDateTime", "activityDateTime", "eventTimestamp"} {
			if at == "" {
				at = f[k]
			}
		}
	}
	l.T, _ = time.Parse(time.RFC3339, at)
	for k, v := range f {
		if v == "" {
			delete(f, k)
		}
	}
	return l
}

// flat gives every value the path to it as its name; a group is there as text too.
func flat(f map[string]string, at string, v any, deep int) {
	if len(f) > 400 || deep > 8 {
		return
	}
	switch v := v.(type) {
	case map[string]any:
		if at != "" {
			b, _ := json.Marshal(v)
			f[at] = string(b[:min(len(b), 8000)])
			at += "."
		}
		ks := make([]string, 0, len(v))
		for k := range v {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			flat(f, at+k, v[k], deep+1)
		}
	case []any:
		b, _ := json.Marshal(v)
		f[at] = string(b[:min(len(b), 8000)])
		if len(v) == 1 {
			if m, ok := v[0].(map[string]any); ok {
				t := f[at]
				flat(f, at, m, deep+1)
				f[at] = t
			}
		}
	case nil:
	default:
		f[at] = fmt.Sprint(v)
	}
}

// Clean checks a list of paths a person typed; * stands for anything in a name.
func Clean(l []string) (out []string, err error) {
	for _, p := range l {
		if p = strings.Trim(strings.TrimSpace(p), `"`); p == "" || p[0] == '#' {
			continue
		}
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("%s isn't a whole path", p)
		}
		if _, err := filepath.Match(p, ""); err != nil {
			return nil, fmt.Errorf("%s isn't a path", p)
		}
		if len(p) > 400 || len(out) == 50 {
			return nil, errors.New("this is too long: 50 paths at most")
		}
		out = append(out, filepath.Clean(p))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

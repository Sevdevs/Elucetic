package logfile

import (
	"os"
	"path/filepath"
	"testing"
)

func add(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(s)
	_ = f.Close()
}

const get = `203.0.113.9 - - [30/Dec/2026:20:00:00 +0200] "GET /a?x=%27or+1 HTTP/1.1" 404 12 "-" "sqlmap/1.7 \"q\""` + "\n"

func TestRead(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "access.log")
	add(t, p, get+get)
	g := []string{filepath.Join(d, "*.log")}
	pl, l, _ := Read(g, nil)
	want := func(n int) {
		t.Helper()
		if len(l) != n {
			t.Errorf("%d lines, not %d", len(l), n)
		}
	}
	want(0) // the past isn't news
	add(t, p, get+get[:20])
	pl, l, _ = Read(g, pl)
	want(1)
	add(t, p, get[20:])
	pl, l, _ = Read(g, pl)
	want(1)
	// Rotated: another file takes its place, at first shorter, then with the same length.
	_ = os.Rename(p, p+".1")
	add(t, p, "10.0.0.1"+get[11:])
	pl, l, _ = Read(g, pl)
	want(1)
	pl, l, _ = Read(g, pl)
	want(0)
	_ = os.WriteFile(p, nil, 0o600) // emptied in place
	pl, _, _ = Read(g, pl)
	add(t, p, get)
	pl, l, _ = Read(g, pl)
	want(1)
	add(t, filepath.Join(d, "new.log"), get)
	pl, l, _ = Read(g, pl)
	want(1)
	_, _, notes := Read([]string{filepath.Join(d, "none*")}, pl)
	if len(notes) != 1 {
		t.Error(notes)
	}
}

func TestParse(t *testing.T) {
	l := Parse(get[:len(get)-1], "")
	if l.Kind != "web" || l.T.IsZero() || l.F["c-ip"] != "203.0.113.9" || l.F["cs-uri-stem"] != "/a" || l.F["cs-uri-query"] != "/a?x=%27or+1" || l.F["sc-status"] != "404" || l.F["cs-user-agent"] != `sqlmap/1.7 "q"` || l.F["cs-referer"] != "" {
		t.Errorf("%+v", l)
	}
	l = Parse(`1.2.3.4 - - [30/Dec/2026:20:00:00 +0200] "\x16\x03\x01" 400 0 "-" "-"`, "")
	if l.Kind != "web" || l.F["cs-uri-query"] == "" {
		t.Errorf("%+v", l)
	}
	l = Parse("2026-12-30 18:00:00 10.0.0.2 POST /a.aspx id=1 443 - 203.0.113.9 Mozilla/5.0+(X) - 200 0", "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus")
	if l.Kind != "web" || l.F["cs-uri-query"] != "/a.aspx?id=1" || l.F["cs-user-agent"] != "Mozilla/5.0 (X)" || l.T.Hour() != 18 {
		t.Errorf("%+v", l)
	}
	for s, k := range map[string]string{
		`{"eventSource":"iam.amazonaws.com","eventName":"CreateUser","awsRegion":"x","eventTime":"2026-12-30T10:00:00Z","requestParameters":{"userName":"a"}}`: "aws",
		`{"time":"2026-12-30T10:00:00Z","operationName":"Sign-in activity","category":"SignInLogs","properties":{"userAgent":"x"}}`:                            "azure-signin",
		`{"category":"AuditLogs","operationName":"Add user"}`:                                      "azure-audit",
		`{"operationName":"MICROSOFT.X/DELETE","category":"Administrative"}`:                       "azure-activity",
		`{"riskEventType":"leakedCredentials"}`:                                                    "azure-risk",
		`{"Operation":"New-InboxRule","Workload":"Exchange","CreationTime":"2026-12-30T10:00:00"}`: "m365",
		`{"protoPayload":{"methodName":"x"}}`:                                                      "gcp",
		`{"eventType":"user.session.start","actor":{"alternateId":"a"}}`:                           "okta",
		`{"a":1}`: "json", `{broken`: "text", "hello": "text",
	} {
		if l := Parse(s, ""); l.Kind != k {
			t.Errorf("%s: %s", s, l.Kind)
		}
	}
	if l := Parse(`{"eventSource":"s","eventName":"n","awsRegion":"r","requestParameters":{"a":{"b":7}}}`, ""); l.F["requestParameters.a.b"] != "7" || l.F["requestParameters"] == "" {
		t.Error(l.F)
	}
}

func TestDocument(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x.json")
	add(t, p, `{"Records":[{"eventSource":"s","eventName":"a","awsRegion":"r"},{"eventSource":"s","eventName":"b","awsRegion":"r"}]}`)
	pl, l, _ := Read([]string{p}, nil)
	if len(l) != 2 || l[1].Kind != "aws" {
		t.Errorf("%+v", l)
	}
	if _, l, _ = Read([]string{p}, pl); len(l) != 0 {
		t.Error("read again")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(get, "")
	f.Add("a b", "#Fields: cs-method cs-uri-stem")
	f.Add(`{"a":[{"b":1}]}`, "")
	f.Fuzz(func(t *testing.T, a, b string) { Parse(a, b) })
}

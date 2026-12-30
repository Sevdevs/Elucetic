package sigma

import (
	"errors"
	"strings"
	"testing"
)

const head = "title: t\nid: 5af54681-df95-4c26-854f-2565e13cfab0\nlogsource: {product: windows, category: process_creation}\ndetection:\n"

func rule(t *testing.T, detection string) (*Rule, error) {
	t.Helper()
	m, err := Read(head + detection)
	if err != nil {
		t.Fatal(err, "\n", detection)
	}
	return Compile(m[0])
}

func TestMatching(t *testing.T) {
	e := map[string]string{"Image": `C:\Windows\System32\cmd.exe`, "CommandLine": `cmd /c "whoami" *x é`, "N": "7", "IP": "10.1.2.3", "Empty": "", "Same": `c:\windows\system32\CMD.EXE`,
		"B64": "aaSQBFAFgA", "EventID": "1"}
	for d, want := range map[string]bool{
		`Image: 'c:\windows\system32\CMD.exe'`:       true,
		`Image: 'c:\windows\\*\cmd.exe'`:             true,
		`Image: 'c:\windows\\*\cmd'`:                 false,
		`Image|endswith: '\cmd.exe'`:                 true,
		`Image|endswith: ['\a.exe', '\cmd.exe']`:     true,
		`Image|startswith: 'C:\Win'`:                 true,
		`Image|cased|startswith: 'c:\win'`:           false,
		`Image|contains: 'system3?\c'`:               true,
		`CommandLine|contains: '\*X'`:                true,
		`CommandLine|contains: '\*y'`:                false,
		`CommandLine|endswith: 'x ?'`:                true,
		`CommandLine|contains|all: [whoami, cmd]`:    true,
		`CommandLine|contains|all: [whoami, dir]`:    false,
		`CommandLine|contains|windash: ' -c '`:       true,
		`CommandLine|re: 'who.mi'`:                   true,
		`CommandLine|re: 'WHO.mi'`:                   false,
		`CommandLine|re|i: 'WHO.mi'`:                 true,
		`N: 7`:                                       true,
		`N|gt: 6`:                                    true,
		`N|lte: 6`:                                   false,
		`IP|cidr: 10.0.0.0/8`:                        true,
		`IP|cidr: ['192.168.0.0/16', '10.2.0.0/16']`: false,
		`Empty: ''`:                                  true,
		`Gone: null`:                                 true,
		`N: null`:                                    false,
		`Gone|exists: false`:                         true,
		`N|exists: true`:                             true,
		`Image|fieldref: Same`:                       true,
		`B64|wide|base64offset|contains: IEX`:        true,
		`B64|base64offset|contains: "I\0E\0X\0"`:     true,
	} {
		r, err := rule(t, "  s:\n    "+d+"\n  condition: s\n")
		if err != nil {
			t.Error(d, err)
		} else if got := r.Match(&Event{Log: Programs, Fields: e}); got != want {
			t.Errorf("%s: %v", d, got)
		}
	}
}

func TestWords(t *testing.T) {
	for d, want := range map[string]bool{"['one', 'nine']": true, "['nine']": false, "\n    '|all': ['ONE', 'three']": true, "\n    '|all': ['one', 'nine']": false, "'t*ee'": true} {
		r, err := rule(t, "  s: "+d+"\n  condition: s\n")
		if err != nil {
			t.Error(d, err)
		} else if got := r.Match(&Event{Log: Programs, Text: "one two", Fields: map[string]string{"A": "three"}}); got != want {
			t.Errorf("%s: %v", d, got)
		}
	}
}

func TestConditions(t *testing.T) {
	const s = "  a1: {A: x}\n  a2: {A: y}\n  b: {B: z}\n  gone: {C: q}\n  condition: "
	e := map[string]string{"A": "x", "B": "z"}
	for c, want := range map[string]bool{
		"a1": true, "a2": false, "not a2": true, "a1 and b": true, "a1 and not b": false, "1 of a*": true, "all of a*": false,
		"a2 or b and not a1": false, "(a2 or b) and a1": true, "not (a2 or not b)": true, "1 of them": true, "not not a1": true,
		"a1 and not gone":          false, // it can't be known whether the exception applies
		"a1 or gone":               true,
		"a1 and not (a2 and gone)": true,
	} {
		r, err := rule(t, s+c+"\n")
		if err != nil {
			t.Error(c, err)
		} else if got := r.Match(&Event{Log: Programs, Fields: e}); got != want {
			t.Errorf("%s: %v", c, got)
		}
	}
	for _, c := range []string{"", "a1 and", "a1 a2", "(a1", "a1)", "nothing", "1 of x*", "and a1", "1 of", strings.Repeat("(", 5000), strings.Repeat("not ", 5000) + "a1"} {
		if _, err := rule(t, s+c+"\n"); err == nil {
			t.Errorf("%.30q was accepted", c)
		}
	}
	var sk Skip
	if _, err := rule(t, s+"a1 | count() > 5\n"); !errors.As(err, &sk) {
		t.Error(err)
	}
}

func TestWindowsOwnRecordOfPrograms(t *testing.T) {
	r, _ := rule(t, "  s: {Image|endswith: '\\x.exe', User: 'PC\\ann', IntegrityLevel: High}\n  f: {OriginalFileName: y.exe}\n  g: {ParentImage|endswith: '\\p.exe'}\n  condition: s and not g\n")
	f := map[string]string{"EventID": "4688", "NewProcessName": `C:\x.exe`, "ParentProcessName": `C:\e.exe`, "SubjectUserName": "ann", "SubjectDomainName": "PC", "TargetUserName": "-", "MandatoryLabel": "S-1-16-12288", "CommandLine": ""}
	hit := false
	for _, e := range Windows("Security", f) {
		hit = hit || r.Match(e)
		if _, ok := e.Fields["CommandLine"]; e.Log == Programs && ok {
			t.Error("a command line that Windows didn't write must be unknown, not empty")
		}
	}
	if !hit {
		t.Error("not found")
	}
}

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"elucetic-watch/kql"
	"elucetic-watch/sigma"
)

func FuzzSyslog(f *testing.F) {
	f.Add("<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8")
	f.Add("<165>1 2003-10-11T22:14:15.003Z h app 1 ID47 [ex@1 iut=\"3\"] msg")
	f.Add("%ASA-6-302013: Built")
	f.Fuzz(func(t *testing.T, s string) {
		e := parseSyslog(s, time.Now())
		if len(e.Msg) > 200000 {
			t.Fatal("long")
		}
	})
}
func FuzzAgentLine(f *testing.F) {
	f.Add([]byte(`{"prog":"sshd","uid":"0","msg":"Failed password for root from 1.2.3.4 port 22 ssh2","xml":"","f":{"a":"b"},"kind":"web"}`))
	f.Add([]byte(`{"xml":"<Event><System><EventID>4625</EventID></System><EventData><Data Name=\"IpAddress\">1.1.1.1</Data></EventData></Event>"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var l AgentLine
		if json.Unmarshal(b, &l) == nil {
			_ = parseAgent(l, time.Now())
		}
	})
}
func FuzzKQL(f *testing.F) {
	h, _ := OpenHub(f.TempDir())
	h.store.Add(&Event{T: time.Now(), Dev: localID, Src: "x", Msg: "hello 1.2.3.4", F: map[string]string{"a": "b"}})
	for _, q := range []string{"Syslog | where Message has \"a\" | summarize count() by bin(TimeGenerated, 1h)", "let x = 5; Events | extend y = parse_json(Message).a[0] | join kind=inner (Events) on Device", "Events | extend a = extract(@\"(\\d+)\", 1, Message) | order by a desc | take 5 | mv-expand z = split(Message, ' ')", "print strcat('a', tostring(1/0)), datetime(2020-01-01) + 1d"} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, q string) {
		if len(q) > 3000 {
			return
		}
		c, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		began := time.Now()
		_, _ = kql.Run(c, q, h.tables(), kql.Options{MaxRows: 100})
		if time.Since(began) > 5*time.Second {
			t.Fatal("didn't stop when told")
		}
	})
}
func FuzzSigma(f *testing.F) {
	f.Add("title: A\nid: 1\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  a:\n    Image|endswith: '\\x.exe'\n    CommandLine|contains|all:\n      - 'a'\n  condition: a and not 1 of b*\nlevel: high\n")
	f.Fuzz(func(t *testing.T, s string) {
		ms, err := sigma.Read(s)
		if err == nil {
			for _, m := range ms {
				_, _ = sigma.Compile(m)
			}
		}
	})
}

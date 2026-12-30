package kql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func testTables() []*Table {
	mk := func(name string, cols []Col, rows [][]any) *Table {
		return &Table{Name: name, Cols: cols, Scan: func(from, to time.Time, emit func([]any) bool) error {
			for _, r := range rows {
				if !emit(append([]any{}, r...)) {
					break
				}
			}
			return nil
		}}
	}
	at := func(min int) time.Time { return now.Add(-time.Duration(min) * time.Minute) }
	return []*Table{
		mk("SecurityEvent", []Col{{"TimeGenerated", "datetime"}, {"Computer", "string"}, {"EventID", "long"}, {"Account", "string"}, {"IpAddress", "string"}, {"CommandLine", "string"}, {"Extra", "dynamic"}}, [][]any{
			{at(5), "PC1", int64(4625), "admin", "203.0.113.9", "", map[string]any{"LogonType": int64(3)}},
			{at(6), "PC1", int64(4625), "admin", "203.0.113.9", "", nil},
			{at(7), "PC1", int64(4625), "Heinz", "10.0.0.4", "", nil},
			{at(8), "PC2", int64(4624), "Heinz", "10.0.0.4", "", nil},
			{at(90), "PC2", int64(4688), "Heinz", "", `powershell.exe -enc aGVsbG8=`, nil},
			{at(60 * 30), "PC2", int64(4720), "old", "", "", nil},
		}),
		mk("Syslog", []Col{{"TimeGenerated", "datetime"}, {"Computer", "string"}, {"SyslogMessage", "string"}}, [][]any{
			{at(10), "fw", "Failed password for root from 203.0.113.9 port 22"}, {at(11), "fw", "deny src=1.2.3.4 port=445"},
		}),
		mk("Owners", []Col{{"Computer", "string"}, {"Owner", "string"}}, [][]any{{"PC1", "Ann"}, {"PC9", "Bob"}}),
	}
}

func run(t *testing.T, q string) *Result {
	t.Helper()
	r, err := Run(context.Background(), q, testTables(), Options{Now: now})
	if err != nil {
		t.Fatalf("%s\n  %v", q, err)
	}
	return r
}

func TestResults(t *testing.T) {
	for _, x := range []struct{ q, want string }{
		{`SecurityEvent | count`, `[[6]]`},
		{`SecurityEvent | where TimeGenerated > ago(1d) | count`, `[[5]]`},
		{`SecurityEvent | where EventID == 4625 | summarize Fails = count() by Account | sort by Fails desc`, `[["admin",2],["Heinz",1]]`},
		{`SecurityEvent | where EventID in (4624, 4625) and Account =~ "HEINZ" | project EventID, Computer`, `[[4625,"PC1"],[4624,"PC2"]]`},
		{`SecurityEvent | summarize count(), dcount(Account), countif(EventID == 4625) by Computer`, `[["PC1",3,2,3],["PC2",3,2,0]]`},
		{`SecurityEvent | summarize arg_max(TimeGenerated, EventID) by Account | project Account, EventID | order by Account asc`, `[["Heinz",4625],["admin",4625],["old",4720]]`},
		{`SecurityEvent | summarize P = round(100.0 * countif(EventID == 4625) / count(), 1)`, `[[50]]`},
		{`SecurityEvent | where TimeGenerated > ago(1d) | summarize count() by bin(TimeGenerated, 1h) | sort by TimeGenerated asc`, `[["2026-12-27T10:00:00Z",1],["2026-12-27T11:00:00Z",4]]`},
		{`SecurityEvent | where EventID == 4688 | extend b64 = extract(@"-enc\s+(\S+)", 1, CommandLine) | project base64_decode_tostring(b64)`, `[["hello"]]`},
		{`SecurityEvent | where isnotempty(IpAddress) and not(ipv4_is_private(IpAddress)) | distinct IpAddress`, `[["203.0.113.9"]]`},
		{`SecurityEvent | where Extra.LogonType == 3 | project tostring(Extra.LogonType)`, `[["3"]]`},
		{`Syslog | parse SyslogMessage with * "for " User " from " IP " port " Port:long | where isnotempty(User) | project User, IP, Port`, `[["root","203.0.113.9",22]]`},
		{`SecurityEvent | where EventID == 4625 | summarize Fails=count() by IpAddress | join kind=inner (Syslog | extend IpAddress = extract(@"from (\S+)", 1, SyslogMessage)) on IpAddress | project IpAddress, Fails, Computer`, `[["203.0.113.9",2,"fw"]]`},
		{`SecurityEvent | join kind=leftanti Owners on Computer | summarize count()`, `[[3]]`},
		{`SecurityEvent | distinct Computer | join kind=leftouter Owners on $left.Computer == $right.Computer | project Computer, Owner`, `[["PC1","Ann"],["PC2",null]]`},
		{`Owners | join kind=fullouter (SecurityEvent | distinct Computer) on Computer | count`, `[[3]]`},
		{"let bad = SecurityEvent | where EventID == 4625 | distinct IpAddress;\nlet n = 1;\nSyslog | extend ip = extract(@\"(\\d+\\.\\d+\\.\\d+\\.\\d+)\", n, SyslogMessage)\n| where ip in (bad) | project ip", `[["203.0.113.9"]]`},
		{`union SecurityEvent, Syslog | summarize count() by Computer | top 1 by Computer desc`, `[["fw",2]]`},
		{`union withsource=T SecurityEvent, Syslog | summarize count() by T`, `[["SecurityEvent",6],["Syslog",2]]`},
		{`search "203.0.113.9" | summarize count() by $table`, `[["SecurityEvent",2],["Syslog",1]]`},
		{`search in (Syslog) "deny" or "nothing" | project Computer`, `[["fw"]]`},
		{`search "power*enc" | count`, `[[1]]`},
		{`SecurityEvent | where * has "powershell" | count`, `[[1]]`},
		{`print x = 7/2, y = 7/2.0, z = strcat("a", 1), w = 1d + 2h, v = case(3 > 5, "a", 3 > 2, "b", "c")`, `[[3,3.5,"a1","1.02:00:00","b"]]`},
		{`range n from 1 to 5 step 2 | summarize sum(n), avg(n), make_list(n)`, `[[9,3,[1,3,5]]]`},
		{`datatable(a:string, b:long) ["x", 1, "y", 2] | where b between (2 .. 9) | project a`, `[["y"]]`},
		{`print l = dynamic(["a","b"]) | mv-expand l | project l`, `[["a"],["b"]]`},
		{`print split("a,b,c", ",")[1], substring("Elucetic", 0, 4), datetime_diff("day", datetime(2026-12-27), datetime(2026-12-25))`, `[["b","Eluc",2]]`},
		{`print format_datetime(datetime(2026-03-05 14:07), "yyyy-MM-dd HH:mm"), replace_regex("abc123", @"(\d)(\d)", @"\2\1")`, `[["2026-03-05 14:07","abc213"]]`},
		{`SecurityEvent | where CommandLine has "enc" and CommandLine !has "powers" | count`, `[[1]]`},
		{`SecurityEvent | where Computer has_any ("pc2", "zz") | take 1 | project-away Extra, CommandLine, Ip*, TimeGenerated`, `[["PC2",4624,"Heinz"]]`},
		{`SecurityEvent | project-rename Pc = Computer | project-keep Pc | distinct *`, `[["PC1"],["PC2"]]`},
		{`Syslog | where toscalar(SecurityEvent | summarize max(EventID)) == 4720 | count`, `[[2]]`},
		{`SecurityEvent | where EventID != 4625 and Account !~ "HEINZ" | project Account`, `[["old"]]`},
		{`SecurityEvent | where EventID !in (4625, 4624, 4688) and not(EventID <> 4720) | count`, `[[1]]`},
		{`SecurityEvent | where EventID == 1 | summarize count()`, `[[0]]`},
		{`SecurityEvent | where EventID == 1 | summarize count() by Account`, `[]`},
		{`SecurityEvent | where TimeGenerated between (datetime(2026-12-27T11:50:00.000Z) .. datetime(2026-12-27 11:54:30)) | count`, `[[3]]`},
		{`Owners // a note
		  | where Owner startswith "a" or Owner endswith "B" | count`, `[[2]]`},
		{`SecurityEvent | project A = 1, B = -EventID | take 1`, `[[1,-4625]]`},
	} {
		r := run(t, x.q)
		b, _ := json.Marshal(r.Rows)
		if string(b) != x.want {
			t.Errorf("%s\n  got  %s\n  want %s", x.q, b, x.want)
		}
	}
}

func TestMistakesAreExplained(t *testing.T) {
	for _, x := range []struct{ q, want string }{
		{``, "Start with the name of a table"},
		{`SecurityEvents | count`, "Did you mean SecurityEvent?"},
		{`SecurityEvent | wher EventID == 1`, "Did you mean where?"},
		{`SecurityEvent | where EventId == 1`, "Did you mean EventID?"},
		{`SecurityEvent | where EventID = 1`, "use =="},
		{`SecurityEvent | where EventID == "4625"`, "leave out the quotes"},
		{`SecurityEvent | where Account == 5`, `needs quotes: "5"`},
		{`SecurityEvent | where Account == admin`, `A text needs quotes: "admin"`},
		{`SecurityEvent | where TimeGenerated > 1d`, "write ago(1d)"},
		{`SecurityEvent | where Account == "x`, "no closing"},
		{`SecurityEvent | where Account == “x”`, "curly quotes"},
		{`SecurityEvent | summarize count() by`, "missing here"},
		{`SecurityEvent | summarize Account`, "make_set(Account)"},
		{`SecurityEvent | where count() > 5`, "belongs after summarize"},
		{`SecurityEvent | extend x = tolowr(Account)`, "Did you mean tolower()?"},
		{`SecurityEvent | where Account matches regex "("`, "pattern isn't valid"},
		{`SecurityEvent | project "C:\Users"`, `put @`},
		{`SecurityEvent | top 5`, "top needs by"},
		{`SecurityEvent where EventID == 1`, "separated by |"},
		{`SecurityEvent | extend a = "x" + "y"`, "strcat"},
		{`SecurityEvent | render piegraph`, "render can draw"},
		{"SecurityEvent\n| where Foo == 1", "Line 2, column 9"},
		{`SecurityEvent | join Owners on Nope`, "left table has no column"},
		{`let a = b; let b = a; a`, "column"},
	} {
		_, err := Run(context.Background(), x.q, testTables(), Options{Now: now})
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s\n  got  %v\n  want %s", x.q, err, x.want)
		}
	}
}

func TestLimits(t *testing.T) {
	big := &Table{Name: "Big", Cols: []Col{{"n", "long"}}, Scan: func(_, _ time.Time, emit func([]any) bool) error {
		for i := int64(0); i < 1e9; i++ {
			if !emit([]any{i}) {
				return nil
			}
		}
		return nil
	}}
	for _, x := range []struct{ q, want string }{{`Big | sort by n asc`, "remember more than"}, {`Big | count`, "took longer"}} {
		if _, err := Run(context.Background(), x.q, []*Table{big}, Options{Limit: 700 * time.Millisecond}); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", x.q, err)
		}
	}
	r, err := Run(context.Background(), `Big | take 5`, []*Table{big}, Options{})
	if err != nil || len(r.Rows) != 5 || r.Scanned > 5 {
		t.Errorf("take reads on: %v %v", r, err)
	}
	r, err = Run(context.Background(), `Big | where n < 5000 | take 5000`, []*Table{big}, Options{MaxRows: 100})
	if err != nil || len(r.Rows) != 100 || !r.Cut || r.Total != 5000 {
		t.Errorf("cut: %v %v", r, err)
	}
}

func FuzzRun(f *testing.F) {
	for _, s := range []string{`SecurityEvent | where EventID == 4625 | summarize count() by bin(TimeGenerated, 1h), Account | render timechart`, `let a = dynamic([1]); union * | where x in (a)`, `print a = (((`, `datatable(a:string)["x"] | mv-expand a to typeof(string)`,
		`Syslog | parse SyslogMessage with * "a" b:int *`, `search in (Syslog) "x*" and Computer has "f"`, `SecurityEvent | join kind=rightanti (Owners) on Computer | project-reorder Ow*`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = Run(context.Background(), s, testTables(), Options{Now: now, Limit: time.Second})
	})
}

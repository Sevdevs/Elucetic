package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every search must find what looking at each event by hand finds, from memory
// and from the files, wherever the line between them is.
func TestSearchFindsWhatIsThere(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	dir := t.TempDir()
	users := []string{"root", "Heinz", "José", "ÅSA", "\u212Aelvin", ""}
	msgs := []string{"Failed password for %s", "Accepted publickey <%s> & more", "SERVICE installed: %s", "Büro \"%s\" \\ temp", strings.Repeat("long ", 700) + "%s"}
	kinds := []string{kLoginFail, kLoginOK, kService, kSudo, kOther}
	var all []Event
	now := time.Now()
	for day := 4; day >= 0; day-- {
		d := now.AddDate(0, 0, -day)
		var b strings.Builder
		for i := 0; i < 700; i++ {
			u := users[r.Intn(len(users))]
			e := Event{ID: uint64(len(all) + 1), T: d.Add(-time.Duration(r.Intn(7200)) * time.Second).UTC().Truncate(time.Millisecond), Dev: []string{"local", "a1b2", "c3"}[r.Intn(3)], Src: "sshd",
				Kind: kinds[r.Intn(len(kinds))], User: u, IP: fmt.Sprintf("10.0.0.%d", r.Intn(9)), Msg: fmt.Sprintf(msgs[r.Intn(len(msgs))], u), F: map[string]string{"port": fmt.Sprint(r.Intn(50))}}
			all = append(all, e)
			j, _ := json.Marshal(e)
			b.Write(j)
			b.WriteString("\n")
			if i%300 == 0 {
				b.WriteString("{\"id\":9,\"cut off\n\n")
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "events-"+d.Format("2006-01-02")+".jsonl"), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenStore(dir)
	if err != nil || len(s.ring) != len(all) || s.ring[0].ID != 1 || !s.all {
		t.Fatal(err, len(s.ring))
	}
	texts := []string{"", "ROOT", "heinz password", "josé", "åsa", "kelvin", "büro", "10.0.0.3", "<root>", "\"heinz\"", "\\ temp", "long", "installed: 7", "nothing-like-this", "&", "i"}
	for n := 0; n < 800; n++ {
		keep := r.Intn(len(all)-1) + 1
		s.ring, s.all = all[len(all)-keep:], false
		q := Query{Text: texts[r.Intn(len(texts))], Dev: []string{"", "", "a1b2", "c3"}[r.Intn(4)], Kind: []string{"", "", "logins", kSudo, "changes"}[r.Intn(5)], Limit: []int{1, 7, 200, 1000}[r.Intn(4)]}
		if r.Intn(3) == 0 {
			q.Before = uint64(r.Intn(len(all)) + 1)
		}
		if r.Intn(3) == 0 {
			q.From = now.Add(-time.Duration(r.Intn(100)) * time.Hour)
		}
		var want []uint64
		for i := len(all) - 1; i >= 0 && len(want) < q.Limit; i-- {
			e := all[i]
			text := strings.ToLower(e.Msg + "\n" + e.User + "\n" + e.IP + "\n" + e.Src + "\n" + e.F["port"])
			ok := (q.Dev == "" || e.Dev == q.Dev) && (q.Kind == "" || kindIs(e.Kind, q.Kind)) && (q.Before == 0 || e.ID < q.Before) && (q.From.IsZero() || !e.T.Before(q.From))
			for _, w := range strings.Fields(strings.ToLower(q.Text)) {
				ok = ok && strings.Contains(text, w)
			}
			if ok {
				want = append(want, e.ID)
			}
		}
		got := s.Search(q)
		if len(got) != len(want) {
			t.Fatalf("%+v with %d in memory: %d found, %d expected", q, keep, len(got), len(want))
		}
		for i := range got {
			if got[i].ID != want[i] {
				t.Fatalf("%+v: place %d is %d, expected %d", q, i, got[i].ID, want[i])
			}
		}
	}
}

func TestBackwardsReadsEveryLine(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	p := filepath.Join(t.TempDir(), "f")
	for n := 0; n < 12; n++ {
		var want []string
		var b strings.Builder
		for size := 0; size < 3<<20; {
			l := strings.Repeat(string(rune('a'+r.Intn(26))), 1+r.Intn([]int{50, 5000, 2 << 20}[n%3]))
			want, size = append(want, l), size+len(l)
			b.WriteString(l + []string{"\n", "\r\n"}[n%2])
		}
		text := b.String()
		if n > 6 {
			text = strings.TrimRight(text, "\r\n")
		}
		_ = os.WriteFile(p, []byte(text), 0o600)
		i := len(want)
		if err := backwards(p, func(l []byte) bool {
			i--
			if i < 0 || string(l) != want[i] {
				t.Fatalf("run %d: line %d is wrong", n, i)
			}
			return true
		}); err != nil || i != 0 {
			t.Fatal(err, i)
		}
	}
}

// Repeats join the open alert, also after it was closed, opened again or its device came back.
func TestRepeatsFindTheirAlert(t *testing.T) {
	h, err := OpenHub(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lock := func() { h.Ingest(localID, []Event{{T: time.Now(), Kind: kLocked, User: "ann", Msg: "x"}}) }
	lock()
	lock()
	if len(h.alerts) != 1 || h.alerts[0].Count != 2 {
		t.Fatal("not joined")
	}
	id := h.alerts[0].ID
	_ = h.CloseAlert(id, "resolved", "", "")
	lock()
	if len(h.alerts) != 2 {
		t.Fatal("a closed alert must stay closed")
	}
	_ = h.CloseAlert(h.alerts[1].ID, "resolved", "", "")
	_ = h.CloseAlert(id, "open", "", "")
	lock()
	if len(h.alerts) != 2 || h.alerts[0].Count != 3 {
		t.Fatal("an alert opened again must be used")
	}
	h.store.closeFile()
}

// Searching, saving and new events at the same time (run with -race).
func TestAtTheSameTime(t *testing.T) {
	h, err := OpenHub(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, f := range []func(i int){
		func(i int) {
			h.Ingest(localID, []Event{{T: time.Now(), Kind: kLoginFail, User: fmt.Sprint("u", i%7), IP: "10.1.1.1", Msg: "failed"}})
		},
		func(i int) { h.store.Search(Query{Text: "failed u3"}) },
		func(i int) { h.Save() },
		func(i int) { h.store.Tidy(30, 100) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				f(i)
			}
		}()
	}
	wg.Wait()
	if n := len(h.store.Search(Query{Limit: 1000})); n != 150 {
		t.Fatal(n)
	}
	h.store.closeFile()
}

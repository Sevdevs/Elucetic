package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWorkGoesUnderTheRightName(t *testing.T) {
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "people.json"), []byte(`{"current":"a","people":[{"id":"a","name":"Ann","role":"admin"},{"id":"b","name":"Ben","role":"junior"}]}`), 0o600)
	b, err := OpenBook(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b.homeDir = home
	if b.who() != "Ann" {
		t.Fatal(b.who())
	}
	var wg sync.WaitGroup
	for i := range 200 { // two people at the same time, and the inbox in between
		p := []gatePerson{{ID: "a", Name: "Ann", Role: "admin"}, {ID: "b", Name: "Ben", Role: "junior"}}[i%2]
		wg.Add(2)
		go func() { defer wg.Done(); b.Inbox() }()
		go func() {
			defer wg.Done()
			defer b.as(p)()
			if b.who() != p.Name || b.me().can("serious") != (p.Role == "admin") || b.team().Current != p.ID {
				t.Error("work of", p.Name, "went to", b.who())
			}
		}()
	}
	wg.Wait()
	func() {
		defer b.as(gatePerson{ID: "z", Name: "Zed", Role: "admin"})() // taken off the list a second ago
		if m := b.me(); m.Name != "Zed" || m.can("serious") {
			t.Error("somebody who left can still", m)
		}
	}()
}

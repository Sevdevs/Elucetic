package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeople(t *testing.T) {
	d := t.TempDir()
	if x := readTeam(d); x.Current != "me" || x.People[0].Role != "admin" {
		t.Fatal(x)
	}
	ok := Team{Current: "a", People: []Person{{"a", " Ann ", "senior"}, {"b", "Ben", "junior"}}}
	if err := saveTeam(d, ok); err != nil {
		t.Fatal(err)
	}
	if x := readTeam(d); len(x.People) != 2 || x.People[0].Name != "Ann" {
		t.Fatal(x)
	}
	for _, bad := range []Team{{}, {Current: "z", People: ok.People}, {Current: "a", People: []Person{{"a", "", "senior"}}}, {Current: "a", People: []Person{{"a", "Ann", "boss"}}},
		{Current: "a", People: []Person{{"a", "Ann", "senior"}, {"b", "ANN", "junior"}}}, {Current: "a", People: []Person{{"a", "Ann", "senior"}, {"a", "Bo", "junior"}}}, {Current: "../x", People: []Person{{"../x", "Ann", "senior"}}}} {
		if saveTeam(d, bad) == nil {
			t.Error("accepted", bad)
		}
	}
	_ = os.WriteFile(filepath.Join(d, "people.json"), []byte("{broken"), 0o600)
	if x := readTeam(d); x.Current != "me" {
		t.Error("a damaged list must not stop Home")
	}
}

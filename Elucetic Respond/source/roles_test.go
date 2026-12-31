package main

import (
	"strings"
	"testing"
)

// A junior may not close what is serious, so making it less serious first mustn't work either.
func TestNoWayAroundClosing(t *testing.T) {
	b, err := OpenBook(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	i, err := b.New("Break-in", "break-in", "", 4)
	if err != nil {
		t.Fatal(err)
	}
	as := func(role string, fn func() error) error {
		b.homeDir = t.TempDir()
		putPeople(t, b.homeDir)
		defer b.as(gatePerson{ID: role[:1], Name: role, Role: role})()
		return fn()
	}
	set := func(sev string) func() error { return func() error { return b.Set(i.ID, "sev", sev) } }
	if err := as("junior", set("1")); err == nil || !strings.Contains(err.Error(), "less serious") {
		t.Error("a junior made it low", err)
	}
	if as("junior", set("3")) == nil {
		t.Error("from critical to high")
	}
	if err := as("senior", set("2")); err != nil {
		t.Error(err)
	}
	if err := as("junior", set("1")); err != nil {
		t.Error("medium to low is a junior's work", err)
	}
	if err := as("junior", set("4")); err != nil {
		t.Error("anybody may sound the alarm", err)
	}
	if as("junior", func() error { return b.me().check("office") }) == nil || as("manager", func() error { return b.me().check("office") }) != nil {
		t.Error("the organisation's details")
	}
}

func putPeople(t *testing.T, dir string) {
	t.Helper()
	if err := writeFile(dir+"/people.json", map[string]any{"current": "a", "people": []Person{{"a", "admin", "admin"}, {"j", "junior", "junior"}, {"s", "senior", "senior"}, {"m", "manager", "manager"}}}); err != nil {
		t.Fatal(err)
	}
}

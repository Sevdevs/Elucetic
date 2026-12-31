package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// With a real PostgreSQL when BACKUP_PG says where it listens (a folder with its socket).
func TestForensicsThereAndBack(t *testing.T) {
	sock := os.Getenv("BACKUP_PG")
	if sock == "" {
		t.Skip("no PostgreSQL")
	}
	data := t.TempDir()
	put(t, data, "evidence.key", "the key")
	var did []string
	run := func(in io.Reader, out io.Writer, args ...string) error {
		did = append(did, args[0])
		if args[0] != "exec" {
			return nil
		}
		c := exec.Command(args[3], args[4:]...)
		for i, a := range c.Args {
			c.Args[i] = strings.ReplaceAll(a, "/app/data", data)
		}
		c.Env = append(os.Environ(), "PGHOST="+sock, "POSTGRES_USER=postgres", "POSTGRES_DB=elutest")
		c.Stdin, c.Stdout, c.Stderr = in, out, os.Stderr
		return c.Run()
	}
	sql := func(q string) string {
		out, err := exec.Command("psql", "-h", sock, "-U", "postgres", "-d", "elutest", "-Atc", q).CombinedOutput()
		if err != nil {
			t.Fatal(string(out))
		}
		return strings.TrimSpace(string(out))
	}
	_ = exec.Command("psql", "-h", sock, "-U", "postgres", "-c", "drop database if exists elutest").Run()
	if out, err := exec.Command("psql", "-h", sock, "-U", "postgres", "-c", "create database elutest").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	sql("create type st as enum('open','closed'); create table cases(id serial primary key, name text not null, s st default 'open'); create table ev(id serial primary key, c int references cases(id) on delete cascade, h bytea); insert into cases(name) values ('één'),('two'); insert into ev(c,h) values (1,'\\x00ff')")
	from := t.TempDir()
	if l, err := dumpForensics(run, from); err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	sql("delete from cases where id=1; insert into cases(name) values ('later'); alter table cases add column extra int; create table later(x int)")
	put(t, data, "evidence.key", "another")
	keep := filepath.Join(t.TempDir(), "keep")
	did = nil
	if err := restoreForensics(run, from, keep); err != nil {
		t.Fatal(err)
	}
	if got := sql("select string_agg(name, ',' order by id) from cases"); got != "één,two" {
		t.Error(got)
	}
	if sql("select encode(h,'hex') from ev") != "00ff" || get(data, "evidence.key") != "the key" {
		t.Error("not everything is back")
	}
	if sql("insert into cases(name) values ('n') returning id") != "3\nINSERT 0 1" {
		t.Error("new cases would get a number that is taken")
	}
	if s := strings.Join(did, " "); s != "exec exec exec stop exec start" {
		t.Error(s)
	}
	// A damaged dump changes nothing, and everything runs again after it.
	put(t, from, dumpFile, "rubbish")
	did = nil
	if err := restoreForensics(run, from, keep); err == nil {
		t.Error("takes rubbish")
	}
	if sql("select count(*) from cases") != "3" || did[len(did)-1] != "start" {
		t.Error("changed by a damaged dump", did)
	}
}

func TestForensicsHalfADump(t *testing.T) {
	n := 0
	run := func(_ io.Reader, out io.Writer, _ ...string) error {
		if n++; n == 1 {
			_, _ = io.WriteString(out, "x")
			return nil
		}
		return errors.New("stopped")
	}
	if l, err := dumpForensics(run, t.TempDir()); err == nil || l != nil {
		t.Error(l)
	}
	if err := restoreForensics(run, t.TempDir(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Error(err)
	}
}

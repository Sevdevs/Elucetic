package main

// The part of a backup that lives in Docker: the database of Forensics, and the key that
// its records of evidence are signed with. The evidence itself is too large for this.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// inDocker runs a command in one of Forensics' containers, or one of docker compose's own.
type inDocker func(in io.Reader, out io.Writer, args ...string) error

const (
	dumpFile = "forensics.dump"
	keysFile = "forensics-keys.tar"
)

func dumpForensics(run inDocker, dir string) ([]string, error) {
	for _, x := range []struct {
		file string
		args []string
	}{
		{dumpFile, []string{"exec", "-T", "postgres", "sh", "-c", `exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc --no-owner`}},
		{keysFile, []string{"exec", "-T", "api", "sh", "-c", `cd /app/data && exec tar -cf - $(ls -d evidence.key keys 2>/dev/null)`}},
	} {
		p := filepath.Join(dir, x.file)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		err = run(nil, f, x.args...)
		if e := f.Close(); err == nil {
			err = e
		}
		if st, e := os.Stat(p); err == nil && (e != nil || st.Size() == 0) {
			err = errors.New("nothing came out of it")
		}
		if err != nil {
			return nil, err // half of it is no use
		}
	}
	return []string{dumpFile, keysFile}, nil
}

// restoreForensics puts both back while nothing uses the database. What was there is
// written to keep first.
func restoreForensics(run inDocker, from, keep string) error {
	if err := os.MkdirAll(keep, 0o700); err != nil {
		return err
	}
	if _, err := dumpForensics(run, keep); err != nil {
		return fmt.Errorf("what is there now could not be kept, so nothing was changed: %w", err)
	}
	give := func(file string, args ...string) error {
		f, err := os.Open(filepath.Join(from, file))
		if err != nil {
			return err
		}
		defer f.Close()
		return run(f, io.Discard, args...)
	}
	if err := give(keysFile, "exec", "-T", "api", "tar", "-xf", "-", "-C", "/app/data"); err != nil {
		return err
	}
	if err := run(nil, io.Discard, "stop", "api", "worker", "beat"); err != nil {
		return err
	}
	// In one go: it all goes in, or nothing changes.
	err := give(dumpFile, "exec", "-T", "postgres", "sh", "-c", `exec pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --single-transaction`)
	if e := run(nil, io.Discard, "start", "api", "worker", "beat"); err == nil {
		err = e
	}
	return err
}

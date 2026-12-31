package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, root, name, text string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func get(root, name string) string {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		return "-"
	}
	return string(b)
}

func platform(t *testing.T) string {
	root := t.TempDir()
	for n, s := range map[string]string{
		"Elucetic Home/people.json": "people", "Elucetic Home/VERSION": "3.4.0", "Elucetic Home/site/index.html": "page",
		"Elucetic Vault/vault/elucetic.vault": "sealed", "Elucetic Watch/watch-data/watch.json": strings.Repeat("alerts ", 40000),
		"Elucetic Watch/watch-data/events/events-1.jsonl": "lines", "Elucetic Watch/watch-data/threats/a.txt": "again",
		"Elucetic Watch/watch-data/watch.json.tmp": "half", "Elucetic Respond/respond-data/i.json": "incidents", "Elucetic.exe": "program",
	} {
		put(t, root, n, s)
	}
	return root
}

func TestBackupAndBack(t *testing.T) {
	root, dir := platform(t), t.TempDir()
	code, pub, err := newCode()
	if err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(t.TempDir(), "d")
	_ = os.WriteFile(dump, []byte("cases"), 0o600)
	name, size, err := makeBackup(root, dir, pub, "3.4.0", false, map[string]string{fromDocker + "/" + dumpFile: dump}, "")
	if err != nil || size == 0 || !backupName.MatchString(name) {
		t.Fatal(name, size, err)
	}
	file := filepath.Join(dir, name)
	raw, _ := os.ReadFile(file)
	for _, s := range []string{"incidents", "sealed", "watch.json", code} {
		if bytes.Contains(raw, []byte(s)) {
			t.Error("readable in the backup:", s)
		}
	}
	var in []string
	_, n, _, err := readBackup(file, strings.ToLower(strings.ReplaceAll(code, "-", " ")), func(n string, _ io.Reader) error { in = append(in, n); return nil })
	if err != nil || n != len(in) {
		t.Fatal(err)
	}
	slices.Sort(in)
	want := []string{"Elucetic Home/people.json", "Elucetic Respond/respond-data/i.json", "Elucetic Vault/vault/elucetic.vault", "Elucetic Watch/watch-data/watch.json", "docker/forensics/forensics.dump"}
	if !slices.Equal(in, want) {
		t.Error(in)
	}
	other, _, _ := newCode()
	for c, says := range map[string]string{other: "isn't the recovery code", "": "isn't a recovery code", code[:28]: "isn't a recovery code"} {
		if _, _, _, err := readBackup(file, c, nil); err == nil || !strings.Contains(err.Error(), says) {
			t.Error(c, err)
		}
	}
	// Every change to the file is seen.
	bent := filepath.Join(dir, "bent")
	head := bytes.IndexByte(raw[len(backupBegin):], '\n') + len(backupBegin) + 1
	head += bytes.IndexByte(raw[head:], '\n') + 1
	cut := func(b []byte) error {
		_ = os.WriteFile(bent, b, 0o600)
		_, _, _, err := readBackup(bent, code, nil)
		return err
	}
	for name, b := range map[string][]byte{"cut": raw[:len(raw)-1], "half": raw[:len(raw)/2], "head only": raw[:head], "longer": append(bytes.Clone(raw), 'x'), "nothing": nil} {
		if cut(b) == nil {
			t.Error(name, "passes")
		}
	}
	for i := 0; i < len(raw); i += max(1, len(raw)/300) {
		b := bytes.Clone(raw)
		b[i] ^= 1
		if cut(b) == nil {
			t.Fatal("a changed byte passes at", i)
		}
	}

	// Back, over newer data. The log lines weren't in it and stay.
	put(t, root, "Elucetic Home/people.json", "ruined")
	put(t, root, "Elucetic Respond/respond-data/new.json", "made later")
	put(t, root, "Elucetic Vault/vault/elucetic.vault", "ruined")
	if _, _, err := prepareRestore(root, file, other, "Ann"); err == nil || restoreReady(root) != nil {
		t.Error("the wrong code leaves something ready", err)
	}
	if got := get(root, "Elucetic Home/people.json"); got != "ruined" {
		t.Error("touched too early", got)
	}
	if _, n, err := prepareRestore(root, file, code, "Ann"); err != nil || n != 5 || restoreReady(root) == nil {
		t.Fatal(n, err)
	}
	if n, err := applyRestore(root); err != nil || n == nil || n.By != "Ann" {
		t.Fatal(n, err)
	}
	for n, want := range map[string]string{"Elucetic Home/people.json": "people", "Elucetic Vault/vault/elucetic.vault": "sealed", "Elucetic Respond/respond-data/i.json": "incidents", "Elucetic Respond/respond-data/new.json": "-",
		"Elucetic Watch/watch-data/events/events-1.jsonl": "lines", "Elucetic.exe": "program", "Elucetic Home/VERSION": "3.4.0", restoreHome + "/new/docker/forensics/forensics.dump": "cases"} {
		if got := get(root, n); got != want {
			t.Errorf("%s: %.20q, want %q", n, got, want)
		}
	}
	old, _ := filepath.Glob(filepath.Join(root, "Elucetic Home", "before-restore", "*", "Elucetic Respond", "respond-data", "new.json"))
	if len(old) != 1 {
		t.Error("what was there is gone")
	}
	if n, err := applyRestore(root); n != nil || err != nil {
		t.Error("twice", n, err)
	}
}

// The power goes at any moment of putting it back: the next start finishes it.
func TestRestoreCutOff(t *testing.T) {
	root, dir := platform(t), t.TempDir()
	code, pub, _ := newCode()
	name, _, err := makeBackup(root, dir, pub, "x", false, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, "Elucetic Home/people.json", "ruined")
	if _, _, err := prepareRestore(root, filepath.Join(dir, name), code, "Ann"); err != nil {
		t.Fatal(err)
	}
	at := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	_ = os.MkdirAll(at("Elucetic Home/before-restore/x"), 0o755) // one was taken away, and its new one not put there yet
	if err := os.Rename(at("Elucetic Home/people.json"), at("Elucetic Home/before-restore/x/people.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(at("Elucetic Watch/watch-data/events"), at(restoreHome+"/new/Elucetic Watch/watch-data/events")); err != nil {
		t.Fatal(err)
	}
	if _, err := applyRestore(root); err != nil {
		t.Fatal(err)
	}
	if get(root, "Elucetic Home/people.json") != "people" || get(root, "Elucetic Watch/watch-data/events/events-1.jsonl") != "lines" {
		t.Error("not finished")
	}
}

func TestBackupCantBringPrograms(t *testing.T) {
	code, pub, _ := newCode()
	for _, n := range []string{"Elucetic.exe", "../x", "Elucetic Home/site/index.html", "Elucetic Watch/watch-data/../../Elucetic.exe", "/etc/passwd", `Elucetic Watch\watch-data\x`, "Elucetic Watch/watch-data/x:stream", "Elucetic Vault/vaultx/a", "Elucetic Home/settings.json/x/..", "C:/x"} {
		p := filepath.Join(t.TempDir(), "b.elb")
		f, _ := os.Create(p)
		s, err := newBackup(f, pub, "x", "")
		if err != nil {
			t.Fatal(err)
		}
		z := gzip.NewWriter(s)
		w := tar.NewWriter(z)
		_ = w.WriteHeader(&tar.Header{Name: n, Size: 1, Mode: 0o600})
		_, _ = w.Write([]byte("x"))
		_, _, _, _ = w.Close(), z.Close(), s.Close(), f.Close()
		root := t.TempDir()
		if _, _, err := prepareRestore(root, p, code, "x"); err == nil || !strings.Contains(err.Error(), "doesn't belong") {
			t.Error(n, err)
		}
	}
}

// Somebody who can write in the backup folder knows the public key: it is in every header.
// That must not be enough to make a backup that is taken for one of ours.
func TestForgedBackup(t *testing.T) {
	root, dir := platform(t), t.TempDir()
	code, keys, _ := newCode()
	_, theirs, _ := newCode()
	put(t, root, "Elucetic Home/accounts.json", "their own administrator")
	forged := append(append([]byte{}, keys[:32]...), theirs[32:]...)
	name, _, err := makeBackup(root, dir, forged, "x", false, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareRestore(root, filepath.Join(dir, name), code, "Ann"); err == nil || !strings.Contains(err.Error(), "wasn't made by your Elucetic") || restoreReady(root) != nil {
		t.Error("a forged backup is taken", err)
	}
	if _, err := newBackup(io.Discard, keys[:32], "x", ""); err == nil {
		t.Error("a backup without a signature")
	}
}

func TestBackupSchedule(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		s    backupSet
		want bool
	}{
		{backupSet{}, false}, {backupSet{On: true}, true}, {backupSet{On: true, Last: now.Add(-23 * time.Hour)}, false}, {backupSet{On: true, Last: now.Add(-25 * time.Hour), Tried: now.Add(-25 * time.Hour)}, true},
		{backupSet{On: true, Last: now.Add(-25 * time.Hour), Tried: now.Add(-time.Minute)}, false},
	} {
		if c.s.due(now) != c.want {
			t.Error(c)
		}
	}
}

func TestBackupPage(t *testing.T) {
	ag, web := webHome(t)
	ag.phase = "running"
	ag.Home.dir = filepath.Join(t.TempDir(), "platform", "Elucetic Home")
	_ = os.MkdirAll(ag.Home.dir, 0o755)
	do := func(method, path, body string) (int, string) {
		c, m, _ := web.do(method, path, body)
		b, _ := json.Marshal(m)
		return c, string(b)
	}
	put(t, ag.root(), "Elucetic Vault/vault/elucetic.vault", "sealed")
	dir := t.TempDir()
	set := func(folder string) (int, string) {
		return do("POST", "/api/backup/set", `{"on":true,"folder":`+quoted(folder)+`}`)
	}
	for _, bad := range []string{"", "backups", filepath.Join(dir, "no"), ag.root(), filepath.Join(ag.root(), "Elucetic Home")} {
		if c, body := set(bad); c == 200 {
			t.Error("takes", bad, body)
		}
	}
	_, body := set(dir)
	i := strings.Index(body, `"code":"`)
	if i < 0 {
		t.Fatal(body)
	}
	code := body[i+8 : i+8+29]
	if _, again := set(dir); strings.Contains(again, `"code":"`) {
		t.Error("the code is shown twice")
	}
	if c, body := do("GET", "/api/backup", ""); c != 200 || strings.Contains(body, code) {
		t.Error(c, body)
	}
	if k, err := os.ReadFile(ag.backupPath()); err != nil || strings.Contains(string(k), code) || strings.Contains(string(k), strings.ReplaceAll(code, "-", "")) {
		t.Error("the code is kept", err)
	}
	ag.ops.DumpForensics = func(string) ([]string, error) { return nil, errors.New("Forensics isn't running") }
	for i := range backupKeep + 2 {
		_ = os.WriteFile(filepath.Join(dir, "elucetic-backup-2020-01-01-0000"+pad(i)+".elb"), nil, 0o600)
	}
	_ = os.WriteFile(filepath.Join(dir, "holiday.jpg"), nil, 0o600)
	if c, body := do("POST", "/api/backup/now", "{}"); c != 200 {
		t.Fatal(body)
	}
	l := listBackups(dir)
	if len(l) != backupKeep || l[0].Size == 0 {
		t.Error(l)
	}
	if _, err := os.Stat(filepath.Join(dir, "holiday.jpg")); err != nil {
		t.Error("deletes what isn't its own")
	}
	if s := ag.backupSettings(); s.Error != "" || !strings.Contains(s.Note, "isn't running") {
		t.Error(s)
	}
	try := `{"file":"` + l[0].Name + `","code":"` + code + `"}`
	if c, body := do("POST", "/api/backup/check", try); c != 200 || !strings.Contains(body, `"files":`) {
		t.Error(c, body)
	}
	if c, body := do("POST", "/api/backup/restore", try); c != 200 || restoreReady(ag.root()) == nil {
		t.Error(c, body)
	}
	if c, _ := do("POST", "/api/backup/leave", "{}"); c != 200 || restoreReady(ag.root()) != nil {
		t.Error("can't change your mind")
	}
	if c, _ := do("POST", "/api/backup/check", `{"file":"../../people.json","code":"`+code+`"}`); c == 200 {
		t.Error("reads any file")
	}
	_ = os.RemoveAll(dir)
	if ag.BackupNow() == nil || ag.backupSettings().Error == "" {
		t.Error("a drive that is gone goes unnoticed")
	}
}

func pad(i int) string { return string([]byte{byte('0' + i/10), byte('0' + i%10)}) }

func quoted(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

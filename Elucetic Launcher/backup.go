package main

// Backups of what people made with Elucetic: devices, alerts, incidents, passwords in the
// Vault, people, settings, and Forensics' cases. Once a day, into a folder of their choice.
//
// This PC can make backups but can't open them. They are encrypted for a key whose other
// half comes from the recovery code, and that code is shown once and kept nowhere. Whoever
// gets hold of the folder, or of this PC, doesn't get what is in older backups.
//
// Anybody can encrypt for a key, so that alone doesn't show who made a backup: somebody who
// can write in the folder could put one there with an account of their own in it. So the
// header is signed as well, with a key that only this PC and the recovery code have. What
// follows the header can only be sealed by whoever made that header.
//
// A backup is a line that names it, a line of JSON (its header), a line with its signature, and then a tar.gz in
// pieces of 64 KB, each sealed with AES-256-GCM. The number of the piece and whether it is
// the last one are part of the seal, so nothing can be left out, moved or cut off.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	backupBegin = "ELUCETIC BACKUP 2\n"
	piece       = 64 << 10
	backupKeep  = 14
	backupEvery = 24 * time.Hour
)

// what goes in, from the platform folder. Everything here is data of the people who work
// with Elucetic; a restore writes nowhere else.
var backupRoots = []string{
	"Elucetic Home/settings.json", "Elucetic Home/people.json", "Elucetic Home/accounts.json", "Elucetic Home/remote.json", "Elucetic Home/remote-key.pem",
	"Elucetic Vault/vault", "Elucetic Watch/watch-data", "Elucetic Respond/respond-data", "Elucetic Console/console-logs",
	"Elucetic Forensics/.env",
}

const (
	watchLines  = "Elucetic Watch/watch-data/events" // large; only when asked for
	fromDocker  = "docker/forensics"                 // the database and the key of Forensics
	restoreHome = "Elucetic Home/restore"
	beforeHome  = "Elucetic Home/before-restore"
)

// notWorth is what Watch downloads again by itself.
func notWorth(rel string) bool {
	return strings.HasPrefix(rel, "Elucetic Watch/watch-data/threats/") || strings.HasPrefix(rel, "Elucetic Watch/watch-data/weaknesses.gz") || strings.HasSuffix(rel, ".tmp")
}

// ---- the code and the key -----------------------------------------------------------

const codeLetters = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // no I, L, O and U: nobody can mix them up

func newRecoveryCode() string {
	b := make([]byte, 25)
	_, _ = rand.Read(b)
	var s strings.Builder
	for i, c := range b {
		if i > 0 && i%5 == 0 {
			s.WriteByte('-')
		}
		s.WriteByte(codeLetters[c&31]) // 25 times 5 bits
	}
	return s.String()
}

func plainCode(code string) string {
	return strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(strings.TrimSpace(code)))
}

func keyFromCode(code string) (*ecdh.PrivateKey, error) {
	code = plainCode(code)
	if len(code) != 25 || strings.Trim(code, codeLetters) != "" {
		return nil, errors.New("that isn't a recovery code: it has five groups of five letters and numbers")
	}
	b, err := hkdf.Key(sha256.New, []byte(code), nil, "Elucetic backup key 1", 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(b)
}

// signFromCode is the other thing the code gives: the key that signs backups. This PC keeps it.
func signFromCode(code string) (ed25519.PrivateKey, error) {
	if _, err := keyFromCode(code); err != nil {
		return nil, err
	}
	b, err := hkdf.Key(sha256.New, []byte(plainCode(code)), nil, "Elucetic backup signature 1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(b), nil
}

type backupHeader struct {
	Made    string `json:"made"`
	Version string `json:"version"`
	For     []byte `json:"for"`  // the public key it was made for
	With    []byte `json:"with"` // the other half of the key of this one backup
	Notes   string `json:"notes,omitempty"`
}

func pieceCipher(shared, header []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, shared, header, "Elucetic backup pieces 1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func pieceNonce(n uint64, last bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[3:], n)
	if last {
		b[11] = 1
	}
	return b
}

type sealWriter struct {
	w   io.Writer
	a   cipher.AEAD
	buf []byte
	n   uint64
}

func (s *sealWriter) Write(p []byte) (int, error) {
	all := len(p)
	for len(p) > 0 {
		if len(s.buf) == piece { // only now is it sure that this isn't the last one
			if err := s.flush(false); err != nil {
				return 0, err
			}
		}
		n := min(piece-len(s.buf), len(p))
		s.buf, p = append(s.buf, p[:n]...), p[n:]
	}
	return all, nil
}

func (s *sealWriter) flush(last bool) error {
	_, err := s.w.Write(s.a.Seal(nil, pieceNonce(s.n, last), s.buf, nil))
	s.n, s.buf = s.n+1, s.buf[:0]
	return err
}

func (s *sealWriter) Close() error { return s.flush(true) }

type openReader struct {
	r    *bufio.Reader
	a    cipher.AEAD
	buf  []byte
	n    uint64
	done bool
}

var errDamaged = errors.New("this backup is damaged or not complete")

func (o *openReader) Read(p []byte) (int, error) {
	for len(o.buf) == 0 {
		if o.done {
			return 0, io.EOF
		}
		b := make([]byte, piece+o.a.Overhead())
		n, err := io.ReadFull(o.r, b)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, errDamaged
		}
		_, err = o.r.Peek(1)
		o.done = err != nil
		if o.buf, err = o.a.Open(nil, pieceNonce(o.n, o.done), b[:n], nil); err != nil {
			return 0, errDamaged
		}
		o.n++
	}
	n := copy(p, o.buf)
	o.buf = o.buf[n:]
	return n, nil
}

// newBackup writes the beginning of a backup for those keys (newCode). What is written to the
// result is encrypted; closing it matters.
func newBackup(w io.Writer, keys []byte, version, notes string) (io.WriteCloser, error) {
	if len(keys) != 32+ed25519.SeedSize {
		return nil, errors.New("the key for backups is damaged: make a new recovery code")
	}
	pub, sign := keys[:32], ed25519.NewKeyFromSeed(keys[32:])
	to, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, errors.New("the key for backups is damaged: make a new recovery code")
	}
	me, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := me.ECDH(to)
	if err != nil {
		return nil, err
	}
	h, _ := json.Marshal(backupHeader{Made: time.Now().Format(time.RFC3339), Version: version, For: pub, With: me.PublicKey().Bytes(), Notes: notes})
	a, err := pieceCipher(shared, h)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, backupBegin+string(h)+"\n"+base64.StdEncoding.EncodeToString(ed25519.Sign(sign, append([]byte(backupBegin), h...)))+"\n"); err != nil {
		return nil, err
	}
	return &sealWriter{w: w, a: a}, nil
}

func backupHead(r *bufio.Reader) (h backupHeader, raw []byte, err error) {
	b := make([]byte, len(backupBegin))
	if _, err := io.ReadFull(r, b); err != nil || string(b) != backupBegin {
		return h, nil, errors.New("this isn't a backup of Elucetic")
	}
	raw, err = r.ReadSlice('\n')
	if err != nil || json.Unmarshal(raw, &h) != nil {
		return h, nil, errDamaged
	}
	return h, bytes.Clone(raw[:len(raw)-1]), nil
}

// openBackup gives the tar.gz inside.
func openBackup(r io.Reader, code string) (io.Reader, backupHeader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	h, raw, err := backupHead(br)
	if err != nil {
		return nil, h, err
	}
	key, err := keyFromCode(code)
	if err != nil {
		return nil, h, err
	}
	if !bytes.Equal(key.PublicKey().Bytes(), h.For) {
		return nil, h, errors.New("this isn't the recovery code of this backup")
	}
	sign, err := signFromCode(code)
	if err != nil {
		return nil, h, err
	}
	line, err := br.ReadSlice('\n')
	sig, e := base64.StdEncoding.DecodeString(strings.TrimSpace(string(line)))
	if err != nil || e != nil || !ed25519.Verify(sign.Public().(ed25519.PublicKey), append([]byte(backupBegin), raw...), sig) {
		return nil, h, errors.New("this backup wasn't made by your Elucetic, or it is damaged. Don't put it back")
	}
	with, err := ecdh.X25519().NewPublicKey(h.With)
	if err != nil {
		return nil, h, errDamaged
	}
	shared, err := key.ECDH(with)
	if err != nil {
		return nil, h, errDamaged
	}
	a, err := pieceCipher(shared, raw)
	if err != nil {
		return nil, h, err
	}
	return &openReader{r: br, a: a}, h, nil
}

// ---- making one ---------------------------------------------------------------------

func addFile(t *tar.Writer, name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	var body io.Reader = f
	size := st.Size()
	if size < 32<<20 { // whole, as it is at one moment
		b, err := io.ReadAll(io.LimitReader(f, 64<<20))
		if err != nil {
			return err
		}
		body, size = bytes.NewReader(b), int64(len(b))
	}
	if err := t.WriteHeader(&tar.Header{Name: name, Size: size, Mode: 0o600, ModTime: st.ModTime(), Format: tar.FormatPAX}); err != nil {
		return err
	}
	n, err := io.Copy(t, io.LimitReader(body, size)) // a log may be longer by now: that part is for tomorrow
	if err == nil && n != size {
		err = fmt.Errorf("%s became shorter while it was read", name)
	}
	return err
}

// backupFiles lists what goes in, by its name in the backup.
func backupFiles(root string, lines bool) (names []string, err error) {
	for _, r := range backupRoots {
		top := filepath.Join(root, filepath.FromSlash(r))
		err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // an app without data yet, or a file that was just replaced
			}
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == watchLines && !lines {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() && !notWorth(rel) {
				names = append(names, rel)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return names, nil
}

// makeBackup writes one to dir and gives its name and size. extra are files from elsewhere, by name.
func makeBackup(root, dir string, pub []byte, version string, lines bool, extra map[string]string, notes string) (string, int64, error) {
	names, err := backupFiles(root, lines)
	if err != nil {
		return "", 0, err
	}
	if len(names) == 0 {
		return "", 0, errors.New("there is nothing to back up")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", 0, fmt.Errorf("the folder %s isn't there. Is the drive connected?", dir)
	}
	name := "elucetic-backup-" + time.Now().Format("2006-01-02-150405") + ".elb"
	tmp := filepath.Join(dir, name+".part")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	err = func() error {
		bw := bufio.NewWriterSize(f, 1<<20)
		s, err := newBackup(bw, pub, version, notes)
		if err != nil {
			return err
		}
		z := gzip.NewWriter(s)
		t := tar.NewWriter(z)
		for _, n := range names {
			if err := addFile(t, n, filepath.Join(root, filepath.FromSlash(n))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		var more []string
		for n := range extra {
			more = append(more, n)
		}
		sort.Strings(more)
		for _, n := range more {
			if err := addFile(t, n, extra[n]); err != nil {
				return err
			}
		}
		for _, c := range []func() error{t.Close, z.Close, s.Close, bw.Flush, f.Sync} {
			if err := c(); err != nil {
				return err
			}
		}
		return nil
	}()
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	st, err := os.Stat(tmp)
	if err != nil {
		return "", 0, err
	}
	return name, st.Size(), os.Rename(tmp, filepath.Join(dir, name))
}

var backupName = regexp.MustCompile(`^elucetic-backup-\d{4}-\d\d-\d\d-\d{6}\.elb$`)

type backupFile struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	At   time.Time `json:"at"`
}

func listBackups(dir string) (l []backupFile) {
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if st, err := e.Info(); err == nil && backupName.MatchString(e.Name()) && st.Mode().IsRegular() {
			l = append(l, backupFile{e.Name(), st.Size(), st.ModTime()})
		}
	}
	slices.SortFunc(l, func(a, b backupFile) int { return strings.Compare(b.Name, a.Name) })
	return
}

// ---- putting one back ---------------------------------------------------------------

// restorable: may a backup hold this name? Only data, never a program.
func restorable(n string) bool {
	if n == "" || strings.ContainsAny(n, "\\:*?\"<>|\x00") || strings.HasPrefix(n, "/") {
		return false
	}
	for _, p := range strings.Split(n, "/") {
		if p == "" || p == "." || p == ".." || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
	}
	if strings.HasPrefix(n, fromDocker+"/") {
		return true
	}
	for _, r := range backupRoots {
		if n == r || strings.HasPrefix(n, r+"/") {
			return true
		}
	}
	return false
}

// readBackup goes through a whole backup and gives each file to put, which may be nil to only check it.
func readBackup(path, code string, put func(name string, r io.Reader) error) (h backupHeader, files int, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return h, 0, 0, err
	}
	defer f.Close()
	in, h, err := openBackup(f, code)
	if err != nil {
		return h, 0, 0, err
	}
	z, err := gzip.NewReader(in)
	if err != nil {
		return h, 0, 0, errDamaged
	}
	t := tar.NewReader(z)
	for {
		x, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return h, files, size, errDamaged
		}
		if x.Typeflag != tar.TypeReg || !restorable(x.Name) {
			return h, files, size, fmt.Errorf("this backup holds something that doesn't belong in one: %.80q", x.Name)
		}
		if put != nil {
			err = put(x.Name, t)
		} else {
			_, err = io.Copy(io.Discard, t)
		}
		if err != nil {
			return h, files, size, err
		}
		files, size = files+1, size+x.Size
	}
	if _, err := io.Copy(io.Discard, z); err != nil { // to the very end, where the last seal is
		return h, files, size, errDamaged
	}
	if _, err := io.Copy(io.Discard, in); err != nil {
		return h, files, size, errDamaged
	}
	return h, files, size, nil
}

type restoreNote struct {
	Made string `json:"made"`
	By   string `json:"by"`
	At   string `json:"at"`
}

// prepareRestore unpacks a backup beside the data and leaves a note. Nothing is replaced
// before Elucetic starts the next time, when no app has the files open.
func prepareRestore(root, path, code, by string) (h backupHeader, files int, err error) {
	dir := filepath.Join(root, filepath.FromSlash(restoreHome))
	if err := os.RemoveAll(dir); err != nil {
		return h, 0, err
	}
	fresh := filepath.Join(dir, "new")
	h, files, _, err = readBackup(path, code, func(n string, r io.Reader) error {
		p := filepath.Join(fresh, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err = io.Copy(f, r); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	})
	if err == nil && files == 0 {
		err = errors.New("there is nothing in this backup")
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return h, files, err
	}
	b, _ := json.Marshal(restoreNote{h.Made, by, time.Now().Format(time.RFC3339)})
	return h, files, os.WriteFile(filepath.Join(dir, "ready.json"), b, 0o600)
}

func restoreReady(root string) *restoreNote {
	var n restoreNote
	if b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(restoreHome), "ready.json")); err != nil || json.Unmarshal(b, &n) != nil {
		return nil
	}
	return &n
}

// applyRestore runs when Elucetic starts, before anything reads the data. What was there
// goes to before-restore, and stays. Cut off half-way, it goes on the next time: whatever
// is still in "new" hasn't been put in its place yet.
func applyRestore(root string) (*restoreNote, error) {
	n := restoreReady(root)
	if n == nil {
		return nil, nil
	}
	at := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	fresh := at(restoreHome + "/new")
	was := at(beforeHome + "/" + strings.NewReplacer(":", "", "+", "_").Replace(n.At))
	for _, r := range backupRoots {
		from, to := filepath.Join(fresh, filepath.FromSlash(r)), at(r)
		if _, err := os.Stat(from); err != nil {
			continue
		}
		if r == "Elucetic Watch/watch-data" { // the log lines stay when the backup has none
			lines := filepath.Join(from, "events")
			if _, err := os.Stat(lines); err != nil {
				if _, err := os.Stat(at(watchLines)); err == nil {
					if err := os.Rename(at(watchLines), lines); err != nil {
						return n, err
					}
				}
			}
		}
		if _, err := os.Stat(to); err == nil {
			keep := filepath.Join(was, filepath.FromSlash(r))
			if err := os.MkdirAll(filepath.Dir(keep), 0o700); err != nil {
				return n, err
			}
			if err := os.Rename(to, keep); err != nil {
				return n, err
			}
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return n, err
		}
		if err := os.Rename(from, to); err != nil {
			return n, err
		}
	}
	return n, os.Remove(at(restoreHome + "/ready.json"))
}

// ---- when, and the page -------------------------------------------------------------

type backupSet struct {
	On     bool      `json:"on"`
	Folder string    `json:"folder"`
	Lines  bool      `json:"lines"` // Watch's log lines too
	Pub    []byte    `json:"pub,omitempty"`
	Last   time.Time `json:"last"`
	Name   string    `json:"name,omitempty"`
	Size   int64     `json:"size,omitempty"`
	Tried  time.Time `json:"tried"`
	Error  string    `json:"error,omitempty"`
	Note   string    `json:"note,omitempty"`
}

type backups struct {
	mu   sync.Mutex
	set  backupSet
	busy bool
}

func (ag *Agent) root() string { return filepath.Dir(ag.Home.dir) }

func (ag *Agent) backupPath() string { return filepath.Join(ag.Home.dir, "backup.json") }

func (ag *Agent) loadBackups() {
	if b, err := os.ReadFile(ag.backupPath()); err == nil {
		_ = json.Unmarshal(b, &ag.bak.set)
	}
}

// change changes the settings and saves them.
func (ag *Agent) changeBackups(fn func(*backupSet)) error {
	ag.bak.mu.Lock()
	defer ag.bak.mu.Unlock()
	fn(&ag.bak.set)
	b, _ := json.MarshalIndent(ag.bak.set, "", " ")
	tmp := ag.backupPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ag.backupPath())
}

func (ag *Agent) backupSettings() backupSet {
	ag.bak.mu.Lock()
	defer ag.bak.mu.Unlock()
	return ag.bak.set
}

// BackupNow makes one, and takes away the oldest of its own when there are more than two weeks of them.
func (ag *Agent) BackupNow() error {
	ag.bak.mu.Lock()
	if ag.bak.busy {
		ag.bak.mu.Unlock()
		return errors.New("a backup is being made already")
	}
	ag.bak.busy = true
	s := ag.bak.set
	ag.bak.mu.Unlock()
	defer func() { ag.bak.mu.Lock(); ag.bak.busy = false; ag.bak.mu.Unlock() }()
	if s.Folder == "" || len(s.Pub) == 0 {
		return errors.New("first choose a folder")
	}
	tmp, err := os.MkdirTemp("", "elucetic-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	note, extra := "", map[string]string{}
	if ag.ops.DumpForensics != nil {
		fs, err := ag.ops.DumpForensics(tmp)
		if err != nil {
			note = "Without the cases of Forensics: " + err.Error()
		}
		for _, f := range fs {
			extra[fromDocker+"/"+f] = filepath.Join(tmp, f)
		}
	}
	name, size, err := makeBackup(ag.root(), s.Folder, s.Pub, ag.Home.Version, s.Lines, extra, note)
	now := time.Now()
	if err != nil {
		ag.Log("bad", "The backup failed: %v", err)
		_ = ag.changeBackups(func(b *backupSet) { b.Tried, b.Error = now, err.Error() })
		return err
	}
	ag.Log("ok", "Backup made: %s", name)
	if note != "" {
		ag.Log("info", "%s", note)
	}
	if l := listBackups(s.Folder); len(l) > backupKeep {
		for _, x := range l[backupKeep:] {
			_ = os.Remove(filepath.Join(s.Folder, x.Name))
		}
	}
	return ag.changeBackups(func(b *backupSet) {
		b.Last, b.Tried, b.Error, b.Name, b.Size, b.Note = now, now, "", name, size, note
	})
}

// backupDue: once a day, and after a failure once an hour.
func (s backupSet) due(now time.Time) bool {
	return s.On && now.Sub(s.Last) >= backupEvery && now.Sub(s.Tried) >= time.Hour
}

func (ag *Agent) BackupLoop(every time.Duration) {
	for {
		select {
		case <-ag.done:
			return
		case <-time.After(every):
		}
		now := time.Now()
		if ag.Unattended { // Forensics isn't running then: it waits half a day for somebody to open Elucetic
			now = now.Add(-12 * time.Hour)
		}
		if ag.Phase() == "running" && ag.backupSettings().due(now) {
			_ = ag.BackupNow()
		}
	}
}

// backupFolder checks a folder somebody typed.
func (ag *Agent) backupFolder(p string) (string, error) {
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if !filepath.IsAbs(p) {
		return "", errors.New(`write the whole folder, such as E:\Elucetic backups`)
	}
	p = filepath.Clean(p)
	if rel, err := filepath.Rel(ag.root(), p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("choose a folder outside Elucetic's own, best on another drive")
	}
	if st, err := os.Stat(p); err != nil || !st.IsDir() {
		return "", errors.New("that folder isn't there. Make it first, or connect the drive")
	}
	f, err := os.CreateTemp(p, "elucetic-try-*.tmp")
	if err != nil {
		return "", errors.New("Elucetic can't write in that folder")
	}
	_ = f.Close()
	return p, os.Remove(f.Name())
}

func (ag *Agent) backupRoutes(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	answer := func(w http.ResponseWriter, v map[string]any, err error) {
		if err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if v == nil {
			v = map[string]any{}
		}
		v["ok"] = true
		writeJSON(w, 200, v)
	}
	type ask struct {
		On     bool
		Folder string
		Lines  bool
		File   string
		Code   string
	}
	do := func(path string, fn func(p Person, q ask) (map[string]any, error)) {
		api(path, http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
			var q ask
			if !readJSON(w, r, &q) {
				return
			}
			p, _ := ag.person(r)
			v, err := fn(p, q)
			answer(w, v, err)
		})
	}
	api("/api/backup", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		s := ag.backupSettings()
		ag.bak.mu.Lock()
		busy := ag.bak.busy
		ag.bak.mu.Unlock()
		same := s.Folder != "" && strings.EqualFold(filepath.VolumeName(s.Folder), filepath.VolumeName(ag.root()))
		answer(w, map[string]any{"on": s.On, "folder": s.Folder, "lines": s.Lines, "last": s.Last, "name": s.Name, "size": s.Size, "error": s.Error, "note": s.Note, "code": len(s.Pub) > 0,
			"busy": busy, "same_drive": same, "files": listBackups(s.Folder), "waiting": restoreReady(ag.root())}, nil)
	})
	do("/api/backup/set", func(p Person, q ask) (map[string]any, error) {
		out := map[string]any{}
		if q.On {
			dir, err := ag.backupFolder(q.Folder)
			if err != nil {
				return nil, err
			}
			q.Folder = dir
			if len(ag.backupSettings().Pub) == 0 {
				code, pub, err := newCode()
				if err != nil {
					return nil, err
				}
				if err := ag.changeBackups(func(s *backupSet) { s.Pub = pub }); err != nil {
					return nil, err
				}
				out["code"] = code // the only time it is shown
			}
		}
		err := ag.changeBackups(func(s *backupSet) {
			if s.On = q.On; q.On {
				s.Folder, s.Lines, s.Error = q.Folder, q.Lines, ""
			}
		})
		ag.Log("ok", "%s turned the daily backup %s", p.Name, map[bool]string{true: "on", false: "off"}[q.On])
		return out, err
	})
	do("/api/backup/code", func(p Person, _ ask) (map[string]any, error) {
		code, pub, err := newCode()
		if err != nil {
			return nil, err
		}
		if err := ag.changeBackups(func(s *backupSet) { s.Pub = pub }); err != nil {
			return nil, err
		}
		ag.Log("ok", "%s made a new recovery code for backups. Older backups keep the old one", p.Name)
		return map[string]any{"code": code}, nil
	})
	do("/api/backup/now", func(Person, ask) (map[string]any, error) { return nil, ag.BackupNow() })
	file := func(q ask) (string, error) {
		s := ag.backupSettings()
		if backupName.MatchString(q.File) && s.Folder != "" {
			return filepath.Join(s.Folder, q.File), nil
		}
		p := strings.Trim(strings.TrimSpace(q.File), `"`) // from another PC, by its whole path
		if !filepath.IsAbs(p) || !strings.HasSuffix(strings.ToLower(p), ".elb") {
			return "", errors.New("choose a backup, or write the whole path of a file that ends in .elb")
		}
		return p, nil
	}
	do("/api/backup/check", func(p Person, q ask) (map[string]any, error) {
		f, err := file(q)
		if err != nil {
			return nil, err
		}
		h, n, size, err := readBackup(f, q.Code, nil)
		if err != nil {
			return nil, err
		}
		ag.Log("ok", "%s checked the backup of %s: all of it can be read", p.Name, h.Made)
		return map[string]any{"made": h.Made, "version": h.Version, "files": n, "size": size, "note": h.Notes}, nil
	})
	do("/api/backup/restore", func(p Person, q ask) (map[string]any, error) {
		f, err := file(q)
		if err != nil {
			return nil, err
		}
		h, n, err := prepareRestore(ag.root(), f, q.Code, p.Name)
		if err != nil {
			return nil, err
		}
		ag.Log("ok", "%s got the backup of %s ready. It is put back when Elucetic starts the next time", p.Name, h.Made)
		return map[string]any{"made": h.Made, "files": n}, nil
	})
	do("/api/backup/leave", func(p Person, _ ask) (map[string]any, error) {
		return nil, os.RemoveAll(filepath.Join(ag.root(), filepath.FromSlash(restoreHome)))
	})
}

// newCode gives a new recovery code, and what this PC keeps of it: the key to encrypt for and
// the key to sign with. Neither opens a backup.
func newCode() (code string, keys []byte, err error) {
	code = newRecoveryCode()
	k, err := keyFromCode(code)
	if err != nil {
		return "", nil, err
	}
	s, err := signFromCode(code)
	if err != nil {
		return "", nil, err
	}
	return code, append(k.PublicKey().Bytes(), s.Seed()...), nil
}

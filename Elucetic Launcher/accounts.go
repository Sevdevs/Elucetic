package main

// Signing in to Elucetic. Passwords, second steps and sessions live here, in
// Elucetic Home, and nowhere else: every other app asks Home who somebody is.
//
// Sign-in is off until an administrator turns it on, which makes accounts.json.
// It keeps people out of the pages. It can't keep out somebody who can open the
// files of this Windows account: they can read the data and delete accounts.json,
// which is also how to get back in when every administrator has lost theirs.

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	cookieName  = "elucetic_session"
	hashRounds  = 600_000 // PBKDF2 with SHA-256, as OWASP advises
	sessionLong = 12 * time.Hour
	sessionIdle = 30 * time.Minute
	minPassword = 12
)

type account struct {
	Salt   string    `json:"salt"`
	Hash   string    `json:"hash"`
	Rounds int       `json:"rounds"`
	Must   bool      `json:"must_change,omitempty"` // a password somebody else gave them
	TOTP   string    `json:"totp,omitempty"`
	Step   int64     `json:"totp_step,omitempty"` // the last code used, so it works once
	Codes  []string  `json:"backup_codes,omitempty"`
	Set    time.Time `json:"set"`
}

type session struct {
	person     string
	made, seen time.Time
	totp       string    // a second step being set up
	sure       time.Time // when they last typed their password
}

type tries struct {
	n     int
	until time.Time
	last  time.Time
}

type Accounts struct {
	mu       sync.Mutex
	path     string
	on       bool
	broken   bool // the file is there but can't be read: nobody gets in
	people   map[string]*account
	sessions map[string]*session // by the hash of the cookie
	tries    map[string]*tries
	now      func() time.Time
	rounds   int
	hashing  chan struct{} // hashing is slow on purpose: not too many at once
}

func OpenAccounts(dir string) *Accounts {
	a := &Accounts{path: filepath.Join(dir, "accounts.json"), people: map[string]*account{}, sessions: map[string]*session{}, tries: map[string]*tries{},
		now: time.Now, rounds: hashRounds, hashing: make(chan struct{}, 2)}
	b, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return a
	}
	a.on = true
	var f struct {
		People map[string]*account `json:"people"`
	}
	if err != nil || json.Unmarshal(b, &f) != nil || len(f.People) == 0 {
		a.broken = true
		return a
	}
	for id, p := range f.People {
		if p != nil {
			a.people[id] = p
		}
	}
	return a
}

func (a *Accounts) save() error {
	b, err := json.MarshalIndent(map[string]any{"people": a.people}, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(a.path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(a.path+".tmp", a.path)
}

func (a *Accounts) On() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.on }

// ---- passwords -------------------------------------------------------------------

func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func (a *Accounts) slowHash(password string, salt []byte, rounds int) []byte {
	a.hashing <- struct{}{}
	defer func() { <-a.hashing }()
	k, err := pbkdf2.Key(sha256.New, password, salt, rounds, 32)
	if err != nil {
		return random(32) // never equal to anything
	}
	return k
}

// The passwords guessers start with, and some for an app like this one. Everything
// shorter than minPassword is refused already.
var common = []string{"password", "passwort", "wagwoord", "qwerty", "qwertz", "azerty", "123456", "abcdef", "letmein", "iloveyou", "welcome", "administrator", "elucetic", "changeme", "football", "sunshine", "princess"}

func checkPassword(pw, name string) error {
	n := utf8.RuneCountInString(pw)
	if n < minPassword {
		return fmt.Errorf("use at least %d characters: three or four unrelated words are easy to remember", minPassword)
	}
	if len(pw) > 256 {
		return errors.New("that password is too long")
	}
	low := strings.ToLower(pw)
	seen := map[rune]bool{}
	for _, r := range low {
		seen[r] = true
	}
	if len(seen) < 5 {
		return errors.New("that password repeats itself too much")
	}
	rest := low
	for _, c := range append(common, strings.Fields(strings.ToLower(name))...) {
		if len(c) >= 3 {
			rest = strings.ReplaceAll(rest, c, "")
		}
	}
	if utf8.RuneCountInString(strings.Trim(rest, "0123456789 !.-_@#$?*")) < 6 {
		return errors.New("that password is one of the first a guesser tries")
	}
	return nil
}

func (a *Accounts) newAccount(pw string, must bool) *account {
	salt := random(16)
	return &account{Salt: base64.StdEncoding.EncodeToString(salt), Hash: base64.StdEncoding.EncodeToString(a.slowHash(pw, salt, a.rounds)), Rounds: a.rounds, Must: must, Set: a.now()}
}

// right takes as long for somebody who doesn't exist as for somebody who does.
func (a *Accounts) right(p *account, pw string) bool {
	if p == nil {
		a.slowHash(pw, make([]byte, 16), a.rounds)
		return false
	}
	salt, e1 := base64.StdEncoding.DecodeString(p.Salt)
	want, e2 := base64.StdEncoding.DecodeString(p.Hash)
	if e1 != nil || e2 != nil || len(want) != 32 || p.Rounds < 1 || p.Rounds > 50_000_000 {
		return false
	}
	return subtle.ConstantTimeCompare(a.slowHash(pw, salt, p.Rounds), want) == 1
}

// ---- the second step -------------------------------------------------------------

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totp(secret []byte, step int64) string { // RFC 6238
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(c[:])
	s := m.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1_000_000)
}

// totpStep is the step a code belongs to: now, or one before or after for clocks that differ.
func totpStep(secret, code string, now time.Time) int64 {
	k, err := b32.DecodeString(secret)
	if err != nil || len(k) < 10 || len(code) != 6 {
		return 0
	}
	s := now.Unix() / 30
	for _, d := range []int64{0, -1, 1} {
		if subtle.ConstantTimeCompare([]byte(totp(k, s+d)), []byte(code)) == 1 {
			return s + d
		}
	}
	return 0
}

func squeeze(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
}

func hashCode(c string) string {
	s := sha256.Sum256([]byte("elucetic backup code " + c))
	return hex.EncodeToString(s[:])
}

// second checks a code from the phone or a backup code, and uses it up.
func (a *Accounts) second(p *account, code string) bool {
	code = squeeze(code)
	if s := totpStep(p.TOTP, code, a.now()); s > 0 {
		if s <= p.Step {
			return false // used already
		}
		p.Step = s
		return a.save() == nil
	}
	if len(code) == 12 {
		if i := slices.Index(p.Codes, hashCode(code)); i >= 0 {
			p.Codes = slices.Delete(p.Codes, i, i+1)
			return a.save() == nil
		}
	}
	return false
}

func newCodes() (show, keep []string) {
	for range 8 {
		c := b32.EncodeToString(random(8))[:12] // 60 bits: too many to guess, so a quick hash will do
		show = append(show, c[:4]+"-"+c[4:8]+"-"+c[8:])
		keep = append(keep, hashCode(c))
	}
	return
}

// ---- signing in ------------------------------------------------------------------

var (
	errWrong   = errors.New("that name, password or code isn't right")
	errNeed2   = errors.New("need code")
	errNeedNew = errors.New("need new password")
)

func (a *Accounts) wait(key string) error {
	if t := a.tries[key]; t != nil && a.now().Before(t.until) {
		s := t.until.Sub(a.now()).Round(time.Second)
		if s < time.Minute {
			return fmt.Errorf("too many wrong tries: wait %d seconds", max(1, int(s.Seconds())))
		}
		return fmt.Errorf("too many wrong tries: wait %d minutes", int(s.Minutes())+1)
	}
	return nil
}

// missed counts a wrong try. After five, each next one makes the wait twice as long.
func (a *Accounts) missed(key string) {
	if len(a.tries) > 1000 { // made-up names must not fill the memory
		for k, t := range a.tries {
			if a.now().After(t.until) && (t.n < 5 || a.now().Sub(t.last) > time.Hour) {
				delete(a.tries, k)
			}
		}
	}
	t := a.tries[key]
	if t == nil || a.now().Sub(t.last) > 24*time.Hour {
		t = &tries{}
		a.tries[key] = t
	}
	t.n++
	t.last = a.now()
	if t.n >= 5 {
		t.until = a.now().Add(min(15*time.Minute, 30*time.Second<<min(t.n-5, 6)))
	}
}

// SignIn gives a new cookie. errNeed2 and errNeedNew mean the password was right
// and one more thing is needed; the page then sends everything again.
func (a *Accounts) SignIn(team Team, name, pw, code, fresh string) (cookie string, who Person, err error) {
	return a.SignInFrom(team, "", name, pw, code, fresh)
}

// SignInFrom counts wrong tries for a name and where they come from, together: somebody on
// another computer who keeps guessing can't lock out the person at this PC.
func (a *Accounts) SignInFrom(team Team, from, name, pw, code, fresh string) (cookie string, who Person, err error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if len(name) > 200 || len(pw) > 1000 {
		return "", who, errWrong
	}
	key := name + "\n" + from
	a.mu.Lock()
	if a.broken {
		a.mu.Unlock()
		return "", who, errors.New("the list of accounts (accounts.json) is damaged. Put a backup of it back")
	}
	if err := a.wait(key); err != nil {
		a.mu.Unlock()
		return "", who, err
	}
	var before *tries
	if t := a.tries[key]; t != nil {
		c := *t
		before = &c
	}
	a.missed(key) // counted before checking, so that many tries at once don't slip through
	for _, p := range team.People {
		if strings.ToLower(p.Name) == name {
			who = p
		}
	}
	acc := a.people[who.ID]
	var copyOf *account
	if acc != nil {
		c := *acc
		copyOf = &c
	}
	a.mu.Unlock()

	ok := a.right(copyOf, pw) // slow, so without holding everybody else up

	a.mu.Lock()
	defer a.mu.Unlock()
	if !ok || a.people[who.ID] != acc || acc == nil {
		return "", who, errWrong
	}
	if acc.Must && fresh != "" { // before a code is used up
		if fresh == pw {
			return "", who, errors.New("choose another password than the one you were given")
		}
		if err := checkPassword(fresh, who.Name); err != nil {
			return "", who, err
		}
	}
	if acc.TOTP != "" {
		if strings.TrimSpace(code) == "" {
			if a.tries[key] = before; before == nil { // the password was right: not a miss
				delete(a.tries, key)
			}
			return "", who, errNeed2
		}
		if fresh == "" && acc.Must { // don't use the code up before the new password comes along
			if totpStep(acc.TOTP, squeeze(code), a.now()) == 0 && !slices.Contains(acc.Codes, hashCode(squeeze(code))) {
				return "", who, errWrong
			}
		} else if !a.second(acc, code) {
			return "", who, errWrong
		}
	}
	delete(a.tries, key)
	if acc.Must {
		if fresh == "" {
			return "", who, errNeedNew
		}
		n := a.newAccount(fresh, false)
		n.TOTP, n.Step, n.Codes = acc.TOTP, acc.Step, acc.Codes
		a.people[who.ID] = n
		if err := a.save(); err != nil {
			a.people[who.ID] = acc
			return "", who, errors.New("the new password could not be saved: " + err.Error())
		}
	}
	return a.open(who.ID), who, nil
}

func hashCookie(c string) string { s := sha256.Sum256([]byte(c)); return hex.EncodeToString(s[:]) }

func (a *Accounts) open(person string) string {
	for k, s := range a.sessions {
		if !a.alive(s) {
			delete(a.sessions, k)
		}
	}
	c := base64.RawURLEncoding.EncodeToString(random(32))
	a.sessions[hashCookie(c)] = &session{person: person, made: a.now(), seen: a.now(), sure: a.now()}
	return c
}

func (a *Accounts) alive(s *session) bool {
	return a.now().Sub(s.made) < sessionLong && a.now().Sub(s.seen) < sessionIdle && a.people[s.person] != nil
}

// Who says whose cookie this is. active: they are using the page, not only looking at it.
func (a *Accounts) Who(team Team, cookie string, active bool) (Person, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[hashCookie(cookie)]
	if cookie == "" || s == nil {
		return Person{}, false
	}
	if !a.alive(s) {
		delete(a.sessions, hashCookie(cookie))
		return Person{}, false
	}
	for _, p := range team.People {
		if p.ID == s.person {
			if active {
				s.seen = a.now()
			}
			return p, true
		}
	}
	return Person{}, false // no longer works here
}

func (a *Accounts) SignOut(cookie string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, hashCookie(cookie))
}

// endOthers signs a person out everywhere, except where they are now.
func (a *Accounts) endOthers(person, but string) {
	for k, s := range a.sessions {
		if s.person == person && (but == "" || k != hashCookie(but)) {
			delete(a.sessions, k)
		}
	}
}

// TurnOn makes the first account, for the administrator who asks.
func (a *Accounts) TurnOn(p Person, pw string) (string, error) {
	if p.Role != "admin" {
		return "", errors.New("only an administrator can turn on sign-in")
	}
	if err := checkPassword(pw, p.Name); err != nil {
		return "", err
	}
	acc := a.newAccount(pw, false)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.on {
		return "", errors.New("sign-in is on already")
	}
	a.people = map[string]*account{p.ID: acc}
	if err := a.save(); err != nil {
		return "", err
	}
	a.on = true
	return a.open(p.ID), nil
}

// confirm asks for the password again before something important.
func (a *Accounts) confirm(p Person, pw string) error {
	key := "again " + p.ID
	a.mu.Lock()
	if err := a.wait(key); err != nil {
		a.mu.Unlock()
		return err
	}
	a.missed(key)
	acc := a.people[p.ID]
	a.mu.Unlock()
	if acc == nil || !a.right(acc, pw) {
		return errors.New("that isn't your password")
	}
	a.mu.Lock()
	delete(a.tries, key)
	a.mu.Unlock()
	return nil
}

const sureFor = 5 * time.Minute

// Sure: did this person type their password a moment ago? A page that somebody left open
// isn't enough for what can't be undone.
func (a *Accounts) Sure(cookie string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[hashCookie(cookie)]
	return s != nil && a.now().Sub(s.sure) < sureFor
}

func (a *Accounts) MakeSure(p Person, pw, cookie string) error {
	if err := a.confirm(p, pw); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.sessions[hashCookie(cookie)]; s != nil && s.person == p.ID {
		s.sure = a.now()
	}
	return nil
}

func (a *Accounts) TurnOff(p Person, pw string) error {
	if err := a.confirm(p, pw); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.Remove(a.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	a.on, a.people, a.sessions = false, map[string]*account{}, map[string]*session{}
	return nil
}

func (a *Accounts) ChangePassword(p Person, old, fresh, cookie string) error {
	if err := a.confirm(p, old); err != nil {
		return err
	}
	if old == fresh {
		return errors.New("that is the password you have now")
	}
	if err := checkPassword(fresh, p.Name); err != nil {
		return err
	}
	n := a.newAccount(fresh, false)
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.people[p.ID]
	if was == nil {
		return errWrong
	}
	n.TOTP, n.Step, n.Codes = was.TOTP, was.Step, was.Codes
	a.people[p.ID] = n
	if err := a.save(); err != nil {
		a.people[p.ID] = was
		return err
	}
	a.endOthers(p.ID, cookie)
	return nil
}

// Give makes a password for somebody else. They must choose their own with it, and
// their second step is cleared: this is also the way back for a lost phone.
func (a *Accounts) Give(id string) (string, error) {
	s := strings.ToLower(b32.EncodeToString(random(10)))
	pw := s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
	n := a.newAccount(pw, true)
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.people[id]
	a.people[id] = n
	if err := a.save(); err != nil {
		if a.people[id] = was; was == nil {
			delete(a.people, id)
		}
		return "", err
	}
	a.endOthers(id, "")
	return pw, nil
}

// Keep forgets the accounts of everybody who isn't in the list any more.
func (a *Accounts) Keep(team Team) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.on {
		return nil
	}
	gone := false
	for id := range a.people {
		if !slices.ContainsFunc(team.People, func(p Person) bool { return p.ID == id }) {
			delete(a.people, id)
			a.endOthers(id, "")
			gone = true
		}
	}
	if gone {
		return a.save()
	}
	return nil
}

func (a *Accounts) Start2(p Person, pw, cookie string) (string, error) {
	if err := a.confirm(p, pw); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[hashCookie(cookie)]
	if s == nil {
		return "", errWrong
	}
	s.totp = b32.EncodeToString(random(20))
	return s.totp, nil
}

// Finish2 turns the second step on once a code shows that the phone has the key.
func (a *Accounts) Finish2(p Person, code, cookie string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, acc := a.sessions[hashCookie(cookie)], a.people[p.ID]
	if s == nil || acc == nil || s.totp == "" {
		return nil, errors.New("start again")
	}
	step := totpStep(s.totp, squeeze(code), a.now())
	if step == 0 {
		return nil, errors.New("that code isn't right. Check that the clock of your phone sets itself")
	}
	show, keep := newCodes()
	was := *acc
	acc.TOTP, acc.Step, acc.Codes = s.totp, step, keep
	if err := a.save(); err != nil {
		*acc = was
		return nil, err
	}
	s.totp = ""
	a.endOthers(p.ID, cookie)
	return show, nil
}

func (a *Accounts) Stop2(p Person, pw string) error {
	if err := a.confirm(p, pw); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.people[p.ID]
	if acc == nil {
		return errWrong
	}
	acc.TOTP, acc.Codes, acc.Step = "", nil, 0
	return a.save()
}

type standing struct {
	Ready bool `json:"ready"` // can sign in
	Must  bool `json:"must"`  // hasn't chosen their own password yet
	Two   bool `json:"two"`
	Codes int  `json:"codes"`
}

func (a *Accounts) Standing(id string) standing {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.people[id]
	if p == nil {
		return standing{}
	}
	return standing{true, p.Must, p.TOTP != "", len(p.Codes)}
}

func cookieOf(r *http.Request) string {
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

func setCookie(w http.ResponseWriter, v string) {
	c := &http.Cookie{Name: cookieName, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if v == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

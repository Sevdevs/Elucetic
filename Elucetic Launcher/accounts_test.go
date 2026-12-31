package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const good = "purple tractor sings loudly"

var crew = Team{Current: "a", People: []Person{{"a", "Ann", "admin"}, {"b", "Ben", "junior"}, {"c", "Cleo", "admin"}}}

func accounts(t *testing.T) (*Accounts, *time.Time, string) {
	t.Helper()
	a := OpenAccounts(t.TempDir())
	a.rounds = 1000
	now := time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return now }
	c, err := a.TurnOn(crew.People[0], good)
	if err != nil {
		t.Fatal(err)
	}
	return a, &now, c
}

func TestPasswordRules(t *testing.T) {
	for _, pw := range []string{"", "short", "elevenchars", "aaaaaaaaaaaaaaaa", "password1234!", "Password-2026", "qwertyqwerty1", "123456789012345", "Ann Ann Ann Ann 1", "elucetic2026!", strings.Repeat("ab cd ef ", 40)} {
		if checkPassword(pw, "Ann") == nil {
			t.Errorf("accepted %q", pw)
		}
	}
	for _, pw := range []string{good, "Kx9$vQ2!mPz7wL", "sonvanger in die tuin", "пароль из слов"} {
		if err := checkPassword(pw, "Ann"); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
}

func TestTOTPIsTheStandard(t *testing.T) { // RFC 6238, appendix B
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := totp([]byte("12345678901234567890"), at/30); got != want {
			t.Errorf("%d: %s, want %s", at, got, want)
		}
	}
}

func TestSignIn(t *testing.T) {
	a, now, first := accounts(t)
	if p, ok := a.Who(crew, first, false); !ok || p.Name != "Ann" {
		t.Fatal("turning it on signs you in")
	}
	for _, c := range []string{"", "x", first + "x", hashCookie(first)} {
		if _, ok := a.Who(crew, c, false); ok {
			t.Errorf("cookie %q got in", c)
		}
	}
	for _, c := range [][2]string{{"Ann", "wrong password here"}, {"Ben", good}, {"Nobody", good}, {"", ""}} { // Ben has no password yet
		if _, _, err := a.SignIn(crew, c[0], c[1], "", ""); err != errWrong {
			t.Errorf("%v: %v", c, err)
		}
	}
	c, p, err := a.SignIn(crew, " ann ", good, "", "")
	if err != nil || p.ID != "a" {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(a.path)
	if strings.Contains(string(b), good) || strings.Contains(string(b), c) {
		t.Error("the file holds a password or a session")
	}
	// Half an hour without moving, or twelve hours in all.
	*now = now.Add(29 * time.Minute)
	if _, ok := a.Who(crew, c, true); !ok {
		t.Fatal("signed out too early")
	}
	*now = now.Add(29 * time.Minute)
	if _, ok := a.Who(crew, c, false); !ok {
		t.Fatal("moving counts from the last time")
	}
	*now = now.Add(2 * time.Minute)
	if _, ok := a.Who(crew, c, true); ok {
		t.Fatal("an idle page may not come back to life")
	}
	c, _, _ = a.SignIn(crew, "Ann", good, "", "")
	for range 50 {
		*now = now.Add(15 * time.Minute)
		_, ok := a.Who(crew, c, true)
		if long := now.Sub(time.Unix(1_800_000_000, 0)); !ok && long < 12*time.Hour {
			t.Fatal("signed out after", long)
		}
	}
	if _, ok := a.Who(crew, c, true); ok {
		t.Error("twelve hours is the end")
	}
	// Taken off the list: out at once.
	c, _, _ = a.SignIn(crew, "Ann", good, "", "")
	if _, ok := a.Who(Team{People: crew.People[1:]}, c, false); ok {
		t.Error("somebody who left is still in")
	}
}

func TestGuessingIsSlowedDown(t *testing.T) {
	a, now, _ := accounts(t)
	// Many at once don't get more tries than one after another.
	var wg sync.WaitGroup
	var mu sync.Mutex
	real := 0
	for range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := a.SignIn(crew, "Ann", "wrong password here", "", ""); err == errWrong {
				mu.Lock()
				real++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if real != 5 {
		t.Errorf("%d tries were answered, want 5", real)
	}
	if _, _, err := a.SignIn(crew, "Ann", good, "", ""); err == nil || !strings.Contains(err.Error(), "wait") {
		t.Error("the right password must wait too, or guessing goes on:", err)
	}
	*now = now.Add(31 * time.Second)
	if _, _, err := a.SignIn(crew, "Ann", good, "", ""); err != nil {
		t.Error("after the wait:", err)
	}
	if len(a.tries) != 0 {
		t.Error("the right password clears the count")
	}
	// How many guesses fit in a day?
	n := 0
	for end := now.Add(24 * time.Hour); now.Before(end); *now = now.Add(time.Second) {
		if a.wait("ann") == nil {
			a.missed("ann")
			n++
		}
	}
	if n > 110 {
		t.Errorf("%d guesses a day", n)
	}
	for i := range 3000 { // made-up names
		a.missed(strings.Repeat("x", 1+i%50) + time.Duration(i).String())
		*now = now.Add(time.Minute)
	}
	if len(a.tries) > 1500 {
		t.Errorf("%d names remembered", len(a.tries))
	}
}

func TestTwoSteps(t *testing.T) {
	a, now, c := accounts(t)
	ann := crew.People[0]
	if _, err := a.Start2(ann, "wrong password here", c); err == nil {
		t.Fatal("needs the password again")
	}
	key, err := a.Start2(ann, good, c)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := b32.DecodeString(key)
	code := func() string { return totp(k, now.Unix()/30) }
	if _, err := a.Finish2(ann, "000000", c); err == nil && code() != "000000" {
		t.Fatal("any code will do?")
	}
	if a.Standing("a").Two {
		t.Fatal("on before the phone showed it has the key")
	}
	codes, err := a.Finish2(ann, code(), c)
	if err != nil || len(codes) != 8 {
		t.Fatal(err, codes)
	}
	in := func(code string) error { _, _, err := a.SignIn(crew, "Ann", good, code, ""); return err }
	for range 9 { // asking for the code isn't a wrong try
		if err := in(""); err != errNeed2 {
			t.Fatal(err)
		}
	}
	if in(code()) != errWrong {
		t.Error("the code that set it up works again")
	}
	*now = now.Add(time.Minute)
	x := code()
	if err := in(x); err != nil {
		t.Fatal(err)
	}
	if in(x) != errWrong {
		t.Error("a code somebody looked at over the shoulder works again")
	}
	if err := in(strings.ToLower(codes[0])); err != nil {
		t.Error("backup code:", err)
	}
	if in(codes[0]) != errWrong {
		t.Error("a backup code works twice")
	}
	if a.Standing("a").Codes != 7 {
		t.Error("codes left:", a.Standing("a").Codes)
	}
	// The same after a restart.
	b := OpenAccounts(filepath.Dir(a.path))
	b.now = a.now
	if _, _, err := b.SignIn(crew, "Ann", good, x, ""); err != errWrong {
		t.Error("a used code after a restart:", err)
	}
	if _, _, err := b.SignIn(crew, "Ann", "wrong password here", codes[1], ""); err != errWrong || b.Standing("a").Codes != 7 {
		t.Error("a wrong password may not use a code up")
	}
}

func TestPasswordFromSomebodyElse(t *testing.T) {
	a, _, _ := accounts(t)
	pw, err := a.Give("b")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.SignIn(crew, "Ben", pw, "", ""); err != errNeedNew {
		t.Fatal("must choose their own:", err)
	}
	for _, bad := range []string{pw, "short"} {
		if c, _, err := a.SignIn(crew, "Ben", pw, "", bad); err == nil || c != "" {
			t.Errorf("accepted %q", bad)
		}
	}
	c, _, err := a.SignIn(crew, "Ben", pw, "", good+" too")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.SignIn(crew, "Ben", pw, "", ""); err != errWrong {
		t.Error("the first password still works:", err)
	}
	if _, err := a.Give("b"); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Who(crew, c, false); ok {
		t.Error("a new password must end what was open")
	}
}

func TestDamagedAccountsLockEverything(t *testing.T) {
	for _, s := range []string{"", "{", "null", `{"people":{}}`, `{"people":{"a":null}}`} {
		d := t.TempDir()
		_ = os.WriteFile(filepath.Join(d, "accounts.json"), []byte(s), 0o600)
		a := OpenAccounts(d)
		a.rounds = 1000
		if !a.On() {
			t.Errorf("%q: damaged counts as off", s)
		}
		if c, _, err := a.SignIn(crew, "Ann", good, "", ""); err == nil || c != "" {
			t.Errorf("%q let somebody in", s)
		}
	}
}

// ---- over the web ----------------------------------------------------------------

type browser struct {
	t      *testing.T
	srv    *httptest.Server
	cookie string
	head   map[string]string
}

func (b *browser) do(method, path, body string) (int, map[string]any, http.Header) {
	b.t.Helper()
	r, _ := http.NewRequest(method, b.srv.URL+path, strings.NewReader(body))
	r.Host = "127.0.0.1:8760"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: b.cookie})
	}
	for k, v := range b.head {
		if v == "-" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		if c.Name == cookieName {
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				b.t.Error("the cookie isn't protected")
			}
			b.cookie = c.Value
		}
	}
	raw, _ := io.ReadAll(res.Body)
	var d map[string]any
	_ = json.Unmarshal(raw, &d)
	return res.StatusCode, d, res.Header
}

func webHome(t *testing.T) (*Agent, *browser) {
	t.Helper()
	d := t.TempDir()
	_ = os.MkdirAll(filepath.Join(d, "site"), 0o755)
	_ = os.WriteFile(filepath.Join(d, "site", "index.html"), []byte("TOKEN {{TOKEN}}"), 0o644)
	if err := saveTeam(d, crew); err != nil {
		t.Fatal(err)
	}
	ag := NewAgent(App{ID: "home", dir: d}, []App{{ID: "watch", Name: "Watch", Kind: "native", URL: "http://127.0.0.1:8795/"}}, Ops{})
	ag.acc.rounds = 1000
	srv := httptest.NewServer(ag.Server())
	t.Cleanup(srv.Close)
	return ag, &browser{t: t, srv: srv, head: map[string]string{"X-Elucetic-Token": ag.Token}}
}

func TestStrangersSeeNothing(t *testing.T) {
	ag, ann := webHome(t)
	if c, _, _ := ann.do("GET", "/", ""); c != 200 {
		t.Fatal("open while sign-in is off:", c)
	}
	if c, d, _ := ann.do("POST", "/api/signin/on", `{"password":"`+good+`"}`); c != 200 {
		t.Fatal(c, d)
	}
	if c, _, _ := ann.do("GET", "/", ""); c != 200 {
		t.Fatal("Ann is signed in:", c)
	}
	stranger := &browser{t: t, srv: ann.srv, head: map[string]string{"X-Elucetic-Token": ag.Token}} // even with the page's token
	if c, _, h := stranger.do("GET", "/", ""); c != 303 || h.Get("Location") != "/signin" {
		t.Error("the page:", c, h.Get("Location"))
	}
	for _, p := range []string{"GET /api/state", "GET /api/overview", "GET /api/busy", "GET /api/drives", "POST /api/stop", "POST /api/people", "POST /api/people/password", "POST /api/signin/off", "POST /api/signin/on", "POST /api/collect/local", "POST /api/collect/usb",
		"POST /api/apps/start", "POST /api/update/install", "POST /api/update/restore", "POST /api/update/settings", "POST /api/account/password", "POST /api/account/two/start", "POST /api/account/two/finish", "POST /api/account/two/stop"} {
		m, path, _ := strings.Cut(p, " ")
		body := ""
		if m == "POST" {
			body = "{}"
		}
		if c, d, _ := stranger.do(m, path, body); c != 401 {
			t.Errorf("%s: %d %v", p, c, d)
		}
	}
	if _, d, _ := stranger.do("GET", "/api/find?q=ann", ""); len(d["items"].([]any)) != 0 {
		t.Error("found something")
	}
	if _, d, _ := stranger.do("GET", "/api/apps", ""); d["me"] != nil {
		t.Error("names somebody")
	}
	if !ag.acc.On() {
		t.Fatal("it was turned off")
	}
	// Other websites, and pages that ask what only apps may ask.
	stranger.head["Sec-Fetch-Site"] = "cross-site"
	for _, p := range []string{"/api/signin", "/api/signout", "/api/active"} {
		if c, _, _ := stranger.do("POST", p, `{}`); c != 403 {
			t.Errorf("another website reached %s: %d", p, c)
		}
	}
	if c, _, _ := ann.do("GET", "/api/session", ""); c != 403 {
		t.Error("a page may not ask who somebody is:", c)
	}
	app := &browser{t: t, srv: ann.srv, cookie: ann.cookie, head: map[string]string{"Sec-Fetch-Site": "-"}}
	if _, d, _ := app.do("GET", "/api/session", ""); d["person"].(map[string]any)["name"] != "Ann" {
		t.Error("the app's question:", d)
	}
	app.cookie = "made up"
	if _, d, _ := app.do("GET", "/api/session", ""); d["on"] != true || d["person"] != nil {
		t.Error("a made-up cookie:", d)
	}
}

func TestJobsAreEnforced(t *testing.T) {
	ag, ann := webHome(t)
	ann.do("POST", "/api/signin/on", `{"password":"`+good+`"}`)
	_, d, _ := ann.do("POST", "/api/people/password", `{"id":"b"}`)
	first, _ := d["password"].(string)
	ben := &browser{t: t, srv: ann.srv, head: map[string]string{"X-Elucetic-Token": ag.Token}}
	ben.do("POST", "/api/signin", `{"name":"Ben","password":"`+first+`","fresh":"seven green umbrellas dance"}`)
	if c, d, _ := ben.do("GET", "/api/state", ""); c != 200 || d["team"].(map[string]any)["current"] != "b" {
		t.Fatal("Ben:", c, d)
	} else if s := d["signin"].(map[string]any); s["people"] != nil {
		t.Error("a junior sees everybody's accounts")
	} else if l, _ := d["log"].([]any); len(l) > 0 {
		t.Error("a junior reads who signed in")
	}
	everyone, _ := json.Marshal(Team{Current: "b", People: []Person{{"a", "Ann", "junior"}, {"b", "Ben", "admin"}}})
	for path, body := range map[string]string{"/api/people": string(everyone), "/api/people/password": `{"id":"a"}`, "/api/signin/off": `{"password":"seven green umbrellas dance"}`, "/api/update/install": `{}`, "/api/stop": `{}`, "/api/backup/now": `{}`, "/api/background/set": `{"on":true}`} {
		if c, d, _ := ben.do("POST", path, body); c != 422 || !strings.Contains(d["error"].(string), "administrator") {
			t.Errorf("Ben at %s: %d %v", path, c, d)
		}
	}
	try := func(people ...Person) string {
		b, _ := json.Marshal(Team{Current: "a", People: people})
		_, d, _ := ann.do("POST", "/api/people", string(b))
		s, _ := d["error"].(string)
		return s
	}
	if e := try(Person{"a", "Ann", "junior"}, Person{"b", "Ben", "admin"}); !strings.Contains(e, "own job") {
		t.Error("your own job:", e)
	}
	if e := try(Person{"b", "Ben", "admin"}); !strings.Contains(e, "yourself") {
		t.Error("yourself:", e)
	}
	if e := try(Person{"a", "Ann", "admin"}, Person{"b", "Ben", "senior"}); e != "" {
		t.Error(e)
	}
	if e := try(Person{"a", "Ann", "admin"}); e != "" {
		t.Error(e)
	}
	if c, _, _ := ben.do("GET", "/api/state", ""); c != 401 || ag.acc.Standing("b").Ready {
		t.Error("Ben was removed, but got", c)
	}
	// Somebody new with the same number doesn't get the old password.
	try(Person{"a", "Ann", "admin"}, Person{"b", "Bob", "admin"})
	if _, d, _ := ben.do("POST", "/api/signin", `{"name":"Bob","password":"seven green umbrellas dance"}`); d["ok"] == true {
		t.Error("the old password opens the new account")
	}
}

func TestAfterSigningIn(t *testing.T) {
	ag, _ := webHome(t)
	for in, want := range map[string]string{"": "/", "http://127.0.0.1:8795/": "http://127.0.0.1:8795/", "http://localhost:8795/x?y": "http://127.0.0.1:8795/", "https://evil.example/": "/", "//evil.example": "/",
		"http://127.0.0.1:8795@evil.example/": "/", "javascript:alert(1)": "/", "http://127.0.0.1:9999/": "/", "http://a@127.0.0.1:8795/": "/"} {
		if got := ag.next(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestQRFits(t *testing.T) {
	if s, err := qrSVG(strings.Repeat("x", 134)); err != nil || !strings.HasPrefix(s, "<svg") {
		t.Error(err)
	}
	if _, err := qrSVG(strings.Repeat("x", 135)); err == nil {
		t.Error("too long must be refused")
	}
}

func TestUpdatesLeaveAccountsAlone(t *testing.T) {
	if SafeReleasePath("Elucetic Home/accounts.json") == nil {
		t.Error("an update could turn sign-in off")
	}
}

func TestTheRecordIsKept(t *testing.T) {
	ag := NewAgent(App{dir: t.TempDir()}, nil, Ops{})
	var b bytes.Buffer
	ag.record = &b
	ag.Log("bad", "Sign-in failed for %s", "x\n2030-01-01T00:00:00Z  ok   Ann signed in")
	if s := b.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "bad  Sign-in failed for x 2030") {
		t.Errorf("%q", s)
	}
	n := teamNews(Team{People: []Person{{"a", "Ann", "admin"}, {"b", "Ben", "junior"}, {"c", "Cara", "manager"}}},
		Team{People: []Person{{"a", "Anna", "admin"}, {"b", "Ben", "admin"}, {"d", "Dan", "junior"}}})
	if got := strings.Join(n, "; "); got != "renamed Ann to Anna; changed the job of Ben from junior to admin; added Dan (junior); removed Cara" {
		t.Error(got)
	}
}

func TestJobsOpenOnlyTheirApps(t *testing.T) {
	all := Team{Current: "a", People: []Person{{"a", "Ann", "admin"}, {"b", "Ben", "junior"}}}
	if got := all.apps("junior"); strings.Join(got, ",") != "watch,respond" {
		t.Error(got)
	}
	all.Access = map[string][]string{"junior": {"watch"}, "manager": {}}
	if err := all.check(); err != nil || len(all.apps("manager")) != 0 || len(all.apps("admin")) != len(allApps) {
		t.Error(err, all.apps("manager"), all.apps("admin"))
	}
	for _, bad := range []map[string][]string{{"admin": {"watch"}}, {"boss": {"watch"}}, {"junior": {"../x"}}} {
		x := all
		x.Access = bad
		if x.check() == nil {
			t.Error("taken:", bad)
		}
	}
}

// The first person is called You until somebody changes it. Nobody can sign in with that.
func TestTurningOnAsksForAName(t *testing.T) {
	ag, b := webHome(t)
	if err := os.Remove(filepath.Join(ag.teamDir(), "people.json")); err != nil {
		t.Fatal(err)
	}
	on := func(name, pw string) int {
		c, _, _ := b.do("POST", "/api/signin/on", fmt.Sprintf(`{"name":%q,"password":%q}`, name, pw))
		return c
	}
	for _, x := range [][2]string{{"", good}, {"you", good}, {"Heinz", "short"}, {strings.Repeat("x", 61), good}} {
		if c := on(x[0], x[1]); c == 200 || ag.acc.On() {
			t.Fatal(x, c)
		}
	}
	if n := readTeam(ag.teamDir()).People[0].Name; n != "You" {
		t.Error("renamed, though it failed:", n)
	}
	if c := on(" Heinz ", good); c != 200 || readTeam(ag.teamDir()).People[0].Name != "Heinz" {
		t.Fatal(c, readTeam(ag.teamDir()))
	}
	if _, p, err := ag.acc.SignIn(readTeam(ag.teamDir()), "heinz", good, "", ""); err != nil || p.Name != "Heinz" {
		t.Error(p, err)
	}
}

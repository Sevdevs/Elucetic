package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What anybody who may open Watch can send. Everything else that sends takes a job.
var forAll = map[string]bool{"/api/alert/close": true, // checks how serious it is itself
	"/api/alert/respond": true, "/api/device/invited": true, "/api/kql": true,
	"/api/search/save": true, "/api/search/drop": true, "/api/board/save": true, "/api/board/drop": true} // their own only

func TestEveryChangeNeedsAJob(t *testing.T) {
	fs, _ := filepath.Glob("*.go")
	found := map[string]bool{}
	for _, f := range fs {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range regexp.MustCompile(`api\((?:post|http\.MethodPost), "(/api/[a-z/]+)"`).FindAllStringSubmatch(string(b), -1) {
			found[m[1]] = true
		}
	}
	if len(found) < 40 {
		t.Fatal("only found", len(found))
	}
	h, err := OpenHub(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNet(h, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "people.json"), []byte(`{"current":"j","people":[{"id":"j","name":"Sipho","role":"junior"},{"id":"m","name":"Anna","role":"manager"},{"id":"s","name":"Naledi","role":"senior"}]}`), 0o600)
	a := &App{h: h, n: n, token: "tok", home: home}
	srv := a.Server()
	call := func(path, body string) string {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = "127.0.0.1:8795"
		r.Header.Set("X-Token", "tok")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Body.String()
	}
	as := func(id string) {
		b, _ := os.ReadFile(filepath.Join(home, "people.json"))
		_ = os.WriteFile(filepath.Join(home, "people.json"), regexp.MustCompile(`"current":"."`).ReplaceAll(b, []byte(`"current":"`+id+`"`)), 0o600)
	}
	for _, id := range []string{"j", "m"} {
		as(id)
		for p := range found {
			if refused := strings.Contains(call(p, `{}`), " can't "); refused == forAll[p] {
				t.Errorf("%s for %s: refused %v", p, id, refused)
			}
		}
	}
	as("s")
	if !strings.Contains(call("/api/logfiles", `{"files":"/etc/passwd"}`), "administrator") {
		t.Error("a senior may have any file on this PC read")
	}
	board := call("/api/board/save", `{"v":"{\"name\":\"Hers\",\"tiles\":[],\"by\":\"j\"}"}`)
	id := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(board)[1]
	as("j")
	if !strings.Contains(call("/api/board/save", `{"v":"{\"id\":\"`+id+`\",\"name\":\"Mine\",\"tiles\":[]}"}`), "somebody else") || !strings.Contains(call("/api/board/drop", `{"id":"`+id+`"}`), "somebody else") {
		t.Error("a junior changes somebody else's dashboard")
	}
	own := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(call("/api/board/save", `{"v":"{\"name\":\"His\",\"tiles\":[]}"}`))[1]
	if s := call("/api/board/drop", `{"id":"`+own+`"}`); !strings.Contains(s, "true") {
		t.Error("not even his own", s)
	}
}

func TestWhatHomeSaysCounts(t *testing.T) {
	list := Team{Current: "me", People: []Person{{"me", "You", "admin"}}} // what is left when the file can't be read
	if list.as(gatePerson{ID: "me", Name: "Heinz", Role: "junior"}).me().can("rules") {
		t.Error("a damaged list makes a junior an administrator")
	}
	if list.as(gatePerson{ID: "x", Name: "X", Role: "admin"}).me().can("rules") {
		t.Error("somebody who is off the list")
	}
}

func TestOwnFilesAreNeverLogs(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	for _, p := range []string{filepath.Join(root, "Elucetic Home", "accounts.json"), filepath.Join(root, "Elucetic Home", "logs", "elucetic.log"), filepath.Join(other, "web.json")} {
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		_ = os.WriteFile(p, []byte("x"), 0o600)
	}
	skip := ownFile(root)
	if !skip(filepath.Join(root, "Elucetic Home", "accounts.json")) || !skip(filepath.Join(other, "..", filepath.Base(root), "Elucetic Home", "accounts.json")) {
		t.Error("the accounts would be read")
	}
	if skip(filepath.Join(root, "Elucetic Home", "logs", "elucetic.log")) || skip(filepath.Join(other, "web.json")) {
		t.Error("an ordinary log")
	}
	h := &Hub{own: skip}
	if ok, own := h.notOwn([]string{filepath.Join(root, "*", "*.json"), filepath.Join(other, "*.json")}); len(ok) != 1 || len(own) != 1 {
		t.Error(ok, own)
	}
	link := filepath.Join(other, "innocent.txt")
	if os.Symlink(filepath.Join(root, "Elucetic Home", "accounts.json"), link) == nil && !skip(link) {
		t.Error("by another name")
	}
}

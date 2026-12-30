package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// Every app must look the same, so its copy of the shared files must match Elucetic Home's.
func TestShellMatchesHome(t *testing.T) {
	const home = "../../Elucetic Home/site/shell/"
	if _, err := os.Stat(home); err != nil {
		t.Skip("Elucetic Home isn't beside this folder")
	}
	files, _ := shellFS.ReadDir("shell")
	if len(files) != 14 {
		t.Fatalf("%d shared files", len(files))
	}
	mux := http.NewServeMux()
	serveShell(mux)
	for _, f := range files {
		want, err := os.ReadFile(home + f.Name())
		got, _ := shellFS.ReadFile("shell/" + f.Name())
		if err != nil || string(want) != string(got) {
			t.Errorf("shell/%s differs from Elucetic Home's: copy it over", f.Name())
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/shell/"+f.Name(), nil))
		if w.Code != 200 || w.Body.Len() != len(want) || w.Header().Get("Content-Type") == "" {
			t.Errorf("%s: %d, %d bytes", f.Name(), w.Code, w.Body.Len())
		}
	}
}

// Watch and Respond read the list of people with the same code.
func TestTeamIsTheSame(t *testing.T) {
	for _, o := range []string{"Watch", "Respond"} {
		b, err := os.ReadFile("../../Elucetic " + o + "/source/team.go")
		if err != nil {
			t.Skip("the other app isn't beside this one")
		}
		if a, _ := os.ReadFile("team.go"); string(a) != string(b) {
			t.Errorf("team.go differs from Elucetic %s's: copy it over", o)
		}
	}
}

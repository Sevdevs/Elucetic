package main

// The look every Elucetic app shares: sidebar, colours, icons and fonts. The files
// in shell/ are copies of Elucetic Home's, served by the app itself so that
// its page loads nothing from another port. shell_test.go checks the copies.

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

//go:embed shell/*.css shell/*.js shell/*.woff2
var shellFS embed.FS

func serveShell(mux *http.ServeMux) {
	types := map[string]string{"css": "text/css; charset=utf-8", "js": "text/javascript; charset=utf-8", "woff2": "font/woff2"}
	files, _ := shellFS.ReadDir("shell")
	for _, f := range files {
		b, _ := shellFS.ReadFile("shell/" + f.Name())
		ct := types[f.Name()[strings.LastIndex(f.Name(), ".")+1:]]
		sum := sha256.Sum256(b)
		tag := `"` + hex.EncodeToString(sum[:8]) + `"`
		mux.HandleFunc("/shell/"+f.Name(), func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.Header().Set("ETag", tag)
			w.Header().Set("Cache-Control", "no-cache") // keep it, but ask if it is still the same
			if ct == "font/woff2" {                     // the fonts never change; asking again each time makes the text jump
				w.Header().Set("Cache-Control", "max-age=604800")
			}
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
		})
	}
}

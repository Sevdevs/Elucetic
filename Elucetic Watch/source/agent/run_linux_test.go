package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Watch refuses, is away, comes back; the agent stops and starts. Every line arrives exactly once.
func TestEveryLineArrivesOnce(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in *after-cursor=c2*) ;; *after-cursor*) exit 1 ;; *) for i in 1 2; do echo '{"__CURSOR":"c'$i'","__REALTIME_TIMESTAMP":"1798326000000000","_UID":"0","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"line '$i'"}'; done ;; esac
exec sleep 60
`
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	var mu sync.Mutex
	var got []string
	asked := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if asked++; asked == 1 {
			http.Error(w, "not now", 503)
			return
		}
		var q struct{ Lines []Line }
		_ = json.NewDecoder(r.Body).Decode(&q)
		for _, l := range q.Lines {
			if l.File == "" {
				got = append(got, l.Msg)
			}
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	s := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	cfg := filepath.Join(dir, "agent.json")
	if err := save(cfg, Config{Server: strings.TrimPrefix(srv.URL, "https://"), Pin: base64.StdEncoding.EncodeToString(s[:]), ID: "a", Key: "k"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		ctx, stop := context.WithTimeout(context.Background(), 11*time.Second)
		if err := run(ctx, cfg); err != nil {
			t.Error(err)
		}
		stop()
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(got, ",") != "line 1,line 2" {
		t.Errorf("%q in %d reports", got, asked)
	}
}

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"elucetic-watch/cloud"
)

func TestCloudAccount(t *testing.T) {
	h := testHub(t)
	mode, asked := "", 0
	var windows []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		switch mode {
		case "bad":
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"errorSummary":"Invalid token provided"}`))
			return
		}
		q := r.URL.Query()
		windows = append(windows, q.Get("since")+" "+q.Get("until"))
		to, _ := time.Parse(time.RFC3339, q.Get("until"))
		from, _ := time.Parse(time.RFC3339, q.Get("since"))
		at := time.Now().Add(-2 * time.Hour)
		var l []string
		if !at.Before(from) && at.Before(to) {
			for i := range 12 {
				l = append(l, fmt.Sprintf(`{"uuid":"u%d","published":"%s","eventType":"user.session.start","actor":{"alternateId":"ann@example.com"},"client":{"ipAddress":"203.0.113.9"},"outcome":{"result":"FAILURE"}}`, i, at.UTC().Format(time.RFC3339)))
			}
			l = append(l, l[0])
		}
		_, _ = w.Write([]byte("[" + strings.Join(l, ",") + "]"))
	}))
	defer s.Close()
	old := cloudClient
	cloudClient = cloud.New()
	cloudClient.To = func(u string) string { return s.URL + "/" + strings.TrimPrefix(u, "https://") }
	cloudClient.Wait = func(time.Duration) {}
	defer func() { cloudClient = old }()

	secret := strings.Repeat("Zq9", 14)
	add := func() error {
		return h.AddCloud("okta", "Ours", map[string]string{"domain": "x.okta.com", "secret": secret})
	}
	mode = "bad"
	if err := add(); err == nil || len(h.clouds) != 0 || strings.Contains(err.Error(), secret) {
		t.Fatal("a key that doesn't work was kept", err)
	}
	mode = ""
	if err := add(); err != nil {
		t.Fatal(err)
	}
	a := h.clouds[0]
	wait := func() {
		for range 200 {
			time.Sleep(20 * time.Millisecond)
			h.mu.Lock()
			done := !a.busy && !a.Looked.IsZero()
			h.mu.Unlock()
			if done {
				return
			}
		}
		t.Fatal("it doesn't end")
	}
	wait()
	if n := h.devs[a.ID].Count; n != 12 {
		t.Error("read", n, "of 12", windows)
	}
	h.mu.Lock()
	state := fmt.Sprint(h.cloudState())
	h.mu.Unlock()
	if strings.Contains(state, secret) {
		t.Error("the page gets the key")
	}
	h.fetchCloud(a) // again: late ones are looked for, but nothing comes twice
	if n := h.devs[a.ID].Count; n != 12 || a.Error != "" {
		t.Error(n, a.Error)
	}
	mode = "bad"
	until := a.Until
	h.fetchCloud(a)
	if a.Error == "" || !a.Until.Equal(until) || h.devs[a.ID].status(time.Now()) != "offline" {
		t.Error("a key that stopped working must show, and nothing may be skipped", a.Error)
	}
	st, _ := os.Stat(h.cloudFile())
	if st == nil || st.Mode().Perm() != 0o600 {
		t.Error("anybody can read the keys")
	}
	b, _ := os.ReadFile(h.cloudFile())
	h2 := testHub(t)
	_ = os.WriteFile(h2.cloudFile(), b, 0o600)
	if h2.loadClouds(); len(h2.clouds) != 1 || h2.clouds[0].Fields["secret"] != secret {
		t.Error("not there after a restart")
	}
	if err := h.Remove(a.ID); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(h.cloudFile()); bytes.Contains(b, []byte(secret)) {
		t.Error("the key is still there")
	}
}

func TestCloudSignInsCountAsLogins(t *testing.T) {
	h := testHub(t)
	h.devs["c"] = &Device{ID: "c", Name: "Entra", Kind: "cloud"}
	var evs []Event
	for i := range 9 {
		evs = append(evs, cloudEvent(cloud.Record{ID: fmt.Sprint(i), JSON: fmt.Sprintf(`{"id":"%d","createdDateTime":"%s","userPrincipalName":"ann@example.com","ipAddress":"203.0.113.9","status":{"errorCode":50126}}`, i, time.Now().UTC().Format(time.RFC3339))}, time.Now()))
	}
	evs = append(evs, cloudEvent(cloud.Record{JSON: fmt.Sprintf(`{"id":"x","createdDateTime":"%s","userPrincipalName":"ann@example.com","ipAddress":"203.0.113.9","status":{"errorCode":0}}`, time.Now().UTC().Format(time.RFC3339))}, time.Now()))
	h.Ingest("c", evs)
	if s := titles(h); !strings.Contains(s, "Password guessing from 203.0.113.9") {
		t.Error(s)
	}
}

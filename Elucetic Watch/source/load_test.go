package main

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Many devices report at the same time, while pages are read and a device is removed.
// Run with -race: rules look at events without holding the hub.
func TestDevicesReportTogether(t *testing.T) {
	h := testHub(t)
	const devices, rounds = 40, 5
	for i := range devices {
		h.devs[fmt.Sprint("d", i)] = &Device{ID: fmt.Sprint("d", i), Name: fmt.Sprint("pc-", i), Kind: "agent"}
	}
	var wg sync.WaitGroup
	for i := range devices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range rounds {
				h.Ingest(fmt.Sprint("d", i), []Event{parseAgent(AgentLine{T: time.Now(), Prog: "sshd", UID: "0",
					Msg: fmt.Sprintf("Accepted publickey for ann from 10.0.0.%d port %d ssh2", i, r)}, time.Now())})
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.mu.Lock()
		delete(h.devs, "d0")
		h.mu.Unlock()
	}()
	wg.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.devs["d0"] != nil {
		t.Fatal("a removed device came back")
	}
}

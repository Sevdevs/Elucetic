package main

import (
	"testing"
	"time"
)

func TestAboutIP(t *testing.T) {
	for m, want := range map[string]bool{"TP-Link Systems Inc.": true, "TP-LINK TECHNOLOGIES CO.,LTD.": true, "AVM GmbH": true, "Apple, Inc.": false, "Intel Corporate": false, "": false, "eero inc.": true} {
		if madeByRouterMaker(m) != want {
			t.Error(m)
		}
	}
	h := hub(t)
	h.nets = []*Network{{ID: "a", Hosts: map[string]*Host{"x": {IP: "10.254.254.4", Given: "Upstairs", Maker: "TP-Link Systems Inc.", Last: time.Now()}}}}
	if a := h.aboutIP("10.254.254.4"); a == nil || a.Name != "Upstairs" || !a.Router {
		t.Errorf("%+v", a)
	}
	for _, s := range []string{"8.8.8.8", "", "x", "10.254.254.5"} {
		if a := h.aboutIP(s); a != nil {
			t.Error(s, a)
		}
	}
	// It is one of these, really: the names in the list of makers.
	found := 0
	for _, m := range makers() {
		if madeByRouterMaker(m) {
			found++
		}
	}
	if found < 1000 {
		t.Error("the names don't fit the list:", found)
	}
}

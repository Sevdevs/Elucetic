//go:build windows

package main

import "elucetic-watch/win"

func readFacts() (Facts, bool) {
	w := win.ReadFacts()
	f := Facts{OS: w.OS, Values: w.Values}
	for _, s := range w.Software {
		f.Software = append(f.Software, Software{Name: s.Name, Version: s.Version, Maker: s.Maker})
	}
	for _, p := range w.Ports {
		f.Ports = append(f.Ports, Port(p))
	}
	return f, true
}

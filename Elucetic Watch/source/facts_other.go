//go:build !windows

package main

// On Linux the agent looks at the machine; Watch itself doesn't.
func readFacts() (Facts, bool) { return Facts{}, false }

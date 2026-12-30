//go:build windows

package main

import "elucetic-watch/win"

func startNews(old map[string]string) (map[string]string, []AgentLine, bool) {
	now, said := win.StartNews(old)
	var out []AgentLine
	for _, s := range said {
		out = append(out, AgentLine{Prog: "files", UID: "0", File: s.Path, Act: s.Act, New: s.New, Old: s.Old, Msg: s.Msg})
	}
	return now, out, true
}

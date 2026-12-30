//go:build !windows

package main

func startNews(old map[string]string) (map[string]string, []AgentLine, bool) { return nil, nil, false }

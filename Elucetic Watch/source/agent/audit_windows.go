package main

type audit struct{}

func newAudit() *audit                { return nil }
func (*audit) text(string) (_ []Line) { return }

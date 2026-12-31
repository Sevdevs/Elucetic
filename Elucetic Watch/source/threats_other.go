//go:build !windows

package main

import (
	"errors"

	"elucetic-watch/win"
)

func connections() []win.Conn { return nil }

func lookups(func(string)) error { return errors.New("only on Windows") }

//go:build !linux && !windows

package guard

import (
	"errors"
	"time"
)

func Put([]Entry, time.Time) error { return errors.New("not on this system") }

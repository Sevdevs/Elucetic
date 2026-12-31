package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Windows locks something for one user with that user's sign-in. When Elucetic runs while
// nobody is signed in (Settings, General), that can't be opened. The keys of cloud accounts and
// messages are then locked with a key of our own, in the user's own folder on this PC.

const sealMark = "ELUCETIC SEAL 1\n"

func ownSealed(b []byte) bool { return bytes.HasPrefix(b, []byte(sealMark)) }

func sealer(key []byte) (cipher.AEAD, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

func ownSeal(key, b []byte) ([]byte, error) {
	a, err := sealer(key)
	if err != nil {
		return nil, err
	}
	n := make([]byte, a.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return a.Seal(append([]byte(sealMark), n...), n, b, []byte(sealMark)), nil
}

func ownUnseal(key, b []byte) ([]byte, error) {
	a, err := sealer(key)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte(sealMark))
	if len(b) < a.NonceSize() {
		return nil, errors.New("too short")
	}
	return a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(sealMark))
}

// backgroundOn: does Elucetic also run while nobody is signed in? Elucetic Home keeps that.
// home is its folder; Watch runs from its own, beside it.
func backgroundOn(home string) bool {
	var s struct {
		On bool `json:"on"`
	}
	b, err := os.ReadFile(filepath.Join(home, "background", "state.json"))
	return err == nil && json.Unmarshal(b, &s) == nil && s.On
}

// reseal locks the kept keys the way that fits now, after the setting changed.
func (h *Hub) reseal(want bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, f := range []struct {
		path string
		ok   bool
		save func() error
	}{{h.cloudFile(), h.cloudBad == "" && len(h.clouds) > 0, h.saveClouds}, {h.outletFile(), h.outletBad == "" && len(h.outlets) > 0, h.saveOutlets}} {
		if b, err := os.ReadFile(f.path); f.ok && err == nil && ownSealed(b) != want {
			_ = f.save()
		}
	}
}

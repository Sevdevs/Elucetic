package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/rand"
	"testing"
)

func TestImageWriterIsExact(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, size := range []int{0, 1, pipeBlock - 1, pipeBlock, pipeBlock + 1, 23<<20 + 77} {
		data := make([]byte, size)
		r.Read(data)
		var out bytes.Buffer
		w := NewImageWriter(&out)
		piece := make([]byte, 3<<20)
		for rest := data; len(rest) > 0; {
			n := copy(piece, rest[:min(len(rest), 1+r.Intn(len(piece)))])
			if _, err := w.Write(piece[:n]); err != nil {
				t.Fatal(err)
			}
			rest = rest[n:] // piece is used again at once: the writer must have its own copy
		}
		if err := w.Finish(); err != nil || w.Finish() != nil {
			t.Fatal(err)
		}
		s, m := sha256.Sum256(data), md5.Sum(data)
		if !bytes.Equal(out.Bytes(), data) || w.SHA256() != hex.EncodeToString(s[:]) || w.MD5() != hex.EncodeToString(m[:]) || w.Copied != int64(size) {
			t.Fatalf("%d bytes: wrong", size)
		}
	}
}

type fullDisk struct{ left int }

func (f *fullDisk) Write(b []byte) (int, error) {
	if f.left -= len(b); f.left < 0 {
		return 0, errors.New("disk full")
	}
	return len(b), nil
}

func TestImageWriterReportsAFullDisk(t *testing.T) {
	w := NewImageWriter(&fullDisk{left: 10 << 20})
	b := make([]byte, 1<<20)
	var err error
	for i := 0; i < 200 && err == nil; i++ {
		_, err = w.Write(b)
	}
	if err == nil || w.Finish() == nil {
		t.Fatal("not reported")
	}
}

func TestSalvageLosesOnlyWhatIsBad(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	const unit = 16
	for n := 0; n < 300; n++ {
		size := uint64(1 + r.Intn(300*unit))
		dev := &fakeDevice{size: size, page: unit, badPages: map[uint64]bool{}}
		for i := r.Intn(12); i > 0; i-- {
			dev.badPages[uint64(r.Intn(int(size/unit)+1))] = true
		}
		buf := bytes.Repeat([]byte{0xEE}, int(size))
		var lost []uint64
		salvage(buf, 0, unit, dev.read, func(o uint64) { lost = append(lost, o/unit) })
		for i := range buf {
			p := uint64(i) / unit
			want := byte(p + 1)
			if dev.badPages[p] {
				want = 0
			}
			if buf[i] != want {
				t.Fatalf("run %d: byte %d is %d, expected %d", n, i, buf[i], want)
			}
		}
		want := 0
		for p := range dev.badPages {
			if p*unit < size {
				want++
			}
		}
		if len(lost) != want {
			t.Fatalf("run %d: %d lost, expected %d", n, len(lost), want)
		}
		for i := 1; i < len(lost); i++ {
			if lost[i] <= lost[i-1] {
				t.Fatal("out of order")
			}
		}
	}
	dev := &fakeDevice{size: 4 << 20, page: 512, badPages: map[uint64]bool{777: true}}
	salvage(make([]byte, 4<<20), 0, 512, dev.read, func(uint64) {})
	if dev.calls > 60 {
		t.Fatalf("%d reads for one bad sector", dev.calls)
	}
}

func BenchmarkImage(b *testing.B) {
	data := make([]byte, 4<<20)
	b.SetBytes(int64(len(data)))
	b.Run("one after another", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		w := NewHashWriter(&fullDisk{left: 1 << 62})
		for i := 0; i < b.N; i++ {
			w.Write(data)
		}
	})
	b.Run("side by side", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		w := NewImageWriter(&fullDisk{left: 1 << 62})
		for i := 0; i < b.N; i++ {
			w.Write(data)
		}
		w.Finish()
	})
}

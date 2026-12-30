package main

// Writing and hashing large images. Reading the source, writing the image,
// SHA-256 and MD5 each go on at the same time, so an image takes as long as the
// slowest of them instead of all of them added up. Free of Windows calls, so it
// is tested on any OS.

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"sync"
	"sync/atomic"
)

const (
	pipeBlock  = 4 << 20
	pipeBlocks = 4 // all the memory it uses: little, because it also runs while memory is being captured
)

type block struct {
	b    []byte
	left atomic.Int32 // how many still have to use it
}

// ImageWriter takes the bytes of an image in order. Finish must be called before
// the hashes are asked for, and before the file is closed.
type ImageWriter struct {
	Copied   int64
	sha, md5 hash.Hash
	free     chan *block
	to       []chan *block
	cur      *block
	wg       sync.WaitGroup
	mu       sync.Mutex
	err      error
	done     bool
}

func NewImageWriter(w io.Writer) *ImageWriter {
	p := &ImageWriter{sha: sha256.New(), md5: md5.New(), free: make(chan *block, pipeBlocks)}
	for i := 0; i < pipeBlocks; i++ {
		p.free <- &block{b: make([]byte, 0, pipeBlock)}
	}
	for _, use := range []func([]byte){
		func(b []byte) { p.sha.Write(b) },
		func(b []byte) { p.md5.Write(b) },
		func(b []byte) {
			if p.failed() == nil {
				if _, err := w.Write(b); err != nil {
					p.mu.Lock()
					p.err = err
					p.mu.Unlock()
				}
			}
		},
	} {
		c := make(chan *block, pipeBlocks)
		p.to = append(p.to, c)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for x := range c {
				use(x.b)
				if x.left.Add(-1) == 0 {
					x.b = x.b[:0]
					p.free <- x
				}
			}
		}()
	}
	return p
}

func (p *ImageWriter) failed() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// Write keeps a copy of b and returns. An error of the file is reported by a
// later Write, or by Finish.
func (p *ImageWriter) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		if err := p.failed(); err != nil {
			return n, err
		}
		if p.cur == nil {
			p.cur = <-p.free
		}
		k := min(len(b), cap(p.cur.b)-len(p.cur.b))
		p.cur.b = append(p.cur.b, b[:k]...)
		b, n = b[k:], n+k
		p.Copied += int64(k)
		if len(p.cur.b) == cap(p.cur.b) {
			p.send()
		}
	}
	return n, nil
}

func (p *ImageWriter) send() {
	x := p.cur
	p.cur = nil
	x.left.Store(int32(len(p.to)))
	for _, c := range p.to {
		c <- x
	}
}

// Finish waits until everything is written and hashed. It may be called again.
func (p *ImageWriter) Finish() error {
	if !p.done {
		p.done = true
		if p.cur != nil && len(p.cur.b) > 0 {
			p.send()
		}
		for _, c := range p.to {
			close(c)
		}
		p.wg.Wait()
	}
	return p.failed()
}

func (p *ImageWriter) SHA256() string { return hex.EncodeToString(p.sha.Sum(nil)) }
func (p *ImageWriter) MD5() string    { return hex.EncodeToString(p.md5.Sum(nil)) }

// salvage reads what it can of a piece that failed as a whole. It reads ever
// smaller parts, and only where reading fails: one bad sector in 4 MB takes some
// 35 reads instead of 8192, which on a failing disk is minutes instead of hours.
// What can't be read becomes zeros and is reported, unit by unit and in order.
func salvage(buf []byte, offset, unit uint64, read ReadAtFunc, lost func(offset uint64)) {
	units := (uint64(len(buf)) + unit - 1) / unit
	part := max((units+7)/8, 1) * unit
	for at := uint64(0); at < uint64(len(buf)); at += part {
		p := buf[at:min(at+part, uint64(len(buf)))]
		if n, err := read(p, offset+at); err == nil && n == len(p) {
			continue
		}
		if uint64(len(p)) > unit {
			salvage(p, offset+at, unit, read, lost)
			continue
		}
		clear(p)
		lost(offset + at)
	}
}

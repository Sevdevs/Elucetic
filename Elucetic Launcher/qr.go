package main

// A QR code for the authenticator app, so that nobody has to type a long key and
// no other website gets to see it. Only what that needs: version 6, level L, up to
// 134 bytes.

import (
	"errors"
	"fmt"
	"strings"
)

const qrSize = 41

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x1d
		if y>>i&1 == 1 {
			z ^= x
		}
	}
	return z
}

func reedSolomon(data []byte, n int) []byte {
	gen := make([]byte, n)
	gen[n-1] = 1
	root := byte(1)
	for range n {
		for j := range gen {
			gen[j] = gfMul(gen[j], root)
			if j+1 < n {
				gen[j] ^= gen[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	out := make([]byte, n)
	for _, b := range data {
		f := b ^ out[0]
		copy(out, out[1:])
		out[n-1] = 0
		for i := range out {
			out[i] ^= gfMul(gen[i], f)
		}
	}
	return out
}

func qr(text string) ([][]bool, error) {
	if len(text) > 134 {
		return nil, errors.New("too long for this QR code")
	}
	// The bytes: mode, length, text, then filling up to 136.
	bits := make([]bool, 0, 136*8)
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, v>>i&1 == 1)
		}
	}
	put(4, 4)
	put(len(text), 8)
	for i := range len(text) {
		put(int(text[i]), 8)
	}
	put(0, min(4, 136*8-len(bits)))
	put(0, (8-len(bits)%8)%8)
	data := make([]byte, 0, 136)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for _, x := range bits[i : i+8] {
			b <<= 1
			if x {
				b |= 1
			}
		}
		data = append(data, b)
	}
	for pad := byte(0xec); len(data) < 136; pad ^= 0xec ^ 0x11 {
		data = append(data, pad)
	}
	// Two blocks of 68, each with 18 bytes to repair it, woven together.
	a, b := data[:68], data[68:]
	ea, eb := reedSolomon(a, 18), reedSolomon(b, 18)
	all := make([]byte, 0, 172)
	for i := range a {
		all = append(all, a[i], b[i])
	}
	for i := range ea {
		all = append(all, ea[i], eb[i])
	}

	m, fixed := make([][]bool, qrSize), make([][]bool, qrSize)
	for i := range m {
		m[i], fixed[i] = make([]bool, qrSize), make([]bool, qrSize)
	}
	set := func(x, y int, v bool) {
		if x >= 0 && y >= 0 && x < qrSize && y < qrSize {
			m[y][x], fixed[y][x] = v, true
		}
	}
	for i := range qrSize {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	dist := func(dx, dy int) int { return max(max(dx, -dx), max(dy, -dy)) }
	for _, c := range [][2]int{{3, 3}, {qrSize - 4, 3}, {3, qrSize - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := dist(dx, dy)
				set(c[0]+dx, c[1]+dy, d != 2 && d != 4)
			}
		}
	}
	for dy := -2; dy <= 2; dy++ { // the small square, at 34, 34
		for dx := -2; dx <= 2; dx++ {
			set(34+dx, 34+dy, dist(dx, dy) != 1)
		}
	}
	format := func(mask int) {
		v := 1<<3 | mask // level L
		rem := v
		for range 10 {
			rem = rem<<1 ^ (rem>>9)*0x537
		}
		f := (v<<10 | rem) ^ 0x5412
		bit := func(i int) bool { return f>>i&1 == 1 }
		for i := range 6 {
			set(8, i, bit(i))
		}
		set(8, 7, bit(6))
		set(8, 8, bit(7))
		set(7, 8, bit(8))
		for i := 9; i < 15; i++ {
			set(14-i, 8, bit(i))
		}
		for i := range 8 {
			set(qrSize-1-i, 8, bit(i))
		}
		for i := 8; i < 15; i++ {
			set(8, qrSize-15+i, bit(i))
		}
		set(8, qrSize-8, true)
	}
	format(0)
	i := 0
	for right := qrSize - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for v := range qrSize {
			for j := range 2 {
				x, y := right-j, v
				if (right+1)&2 == 0 {
					y = qrSize - 1 - v
				}
				if !fixed[y][x] {
					if i < len(all)*8 {
						m[y][x] = all[i>>3]>>(7-i&7)&1 == 1
					}
					i++
				}
			}
		}
	}
	masks := []func(x, y int) bool{
		func(x, y int) bool { return (x+y)%2 == 0 }, func(x, y int) bool { return y%2 == 0 }, func(x, y int) bool { return x%3 == 0 }, func(x, y int) bool { return (x+y)%3 == 0 },
		func(x, y int) bool { return (x/3+y/2)%2 == 0 }, func(x, y int) bool { return x*y%2+x*y%3 == 0 }, func(x, y int) bool { return (x*y%2+x*y%3)%2 == 0 }, func(x, y int) bool { return ((x+y)%2+x*y%3)%2 == 0 }}
	flip := func(k int) {
		for y := range m {
			for x := range m[y] {
				if !fixed[y][x] && masks[k](x, y) {
					m[y][x] = !m[y][x]
				}
			}
		}
	}
	best, low := 0, 1<<30
	for k := range masks {
		flip(k)
		format(k)
		if p := ugly(m); p < low {
			best, low = k, p
		}
		flip(k)
	}
	flip(best)
	format(best)
	return m, nil
}

// ugly scores what makes a code hard to read: long runs, big blocks, too much of one colour.
func ugly(m [][]bool) (p int) {
	dark := 0
	for y := range qrSize {
		h, v := 1, 1
		for x := range qrSize {
			if m[y][x] {
				dark++
			}
			if x == 0 {
				continue
			}
			for _, r := range []struct {
				run  *int
				same bool
			}{{&h, m[y][x] == m[y][x-1]}, {&v, m[x][y] == m[x-1][y]}} {
				if !r.same {
					*r.run = 1
				} else if *r.run++; *r.run == 5 {
					p += 3
				} else if *r.run > 5 {
					p++
				}
			}
			if y > 0 && m[y][x] == m[y][x-1] && m[y][x] == m[y-1][x] && m[y][x] == m[y-1][x-1] {
				p += 3
			}
		}
	}
	d := dark*20 - qrSize*qrSize*10
	return p + max(d, -d)/(qrSize*qrSize)*10
}

// qrSVG draws it black on white, whatever the theme, with the empty edge readers need.
func qrSVG(text string) (string, error) {
	m, err := qr(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for y := range m {
		for x := range m[y] {
			if m[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	return fmt.Sprintf(`<svg viewBox="0 0 %d %d" role="img" aria-label="QR code for your authenticator app" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#fff"/><path fill="#000" d="%s"/></svg>`, qrSize+8, qrSize+8, b.String()), nil
}

// Package threat knows which addresses, sites and files others have seen doing harm. The
// lists are public ones, fetched as they are, and a person's own. Nothing is asked of
// anybody: what a computer here does is compared here.
package threat

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// List is one source.
type List struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	What  string     `json:"what"`
	Of    string     `json:"of"` // addresses, sites, files
	Home  string     `json:"home"`
	Terms string     `json:"terms"`
	Ask   bool       `json:"ask"` // only used when somebody turns it on
	Least int        `json:"-"`   // with fewer entries something is wrong with it
	URLs  [][]string `json:"-"`   // its parts, and of each the places that have it, best first
}

const Own = "own"

var Lists = []*List{
	{ID: "networks", Name: "Networks run by criminals", Of: "addresses", Least: 300,
		What: "Whole networks that were taken over or rented for crime. Nothing good comes from them or goes to them.",
		Home: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", Terms: "The Spamhaus Project, DROP. Free for everybody.",
		URLs: [][]string{{"https://www.spamhaus.org/drop/drop_v4.json"}, {"https://www.spamhaus.org/drop/drop_v6.json"}}},
	{ID: "attackers", Name: "Addresses that attack", Of: "addresses", Least: 2000,
		What: "Addresses that are on three or more public lists for attacks, spam or malware.",
		Home: "https://github.com/stamparm/ipsum", Terms: "IPsum by Miroslav Stampar. Public domain.",
		URLs: [][]string{{"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"}}},
	{ID: "sites", Name: "Bad sites", Of: "sites", Least: 20000,
		What: "Sites for malware, phishing and scams, and servers that give orders to infected computers.",
		Home: "https://gitlab.com/hagezi/mirror", Terms: "HaGeZi's Threat Intelligence Feeds, medium. GPL 3.",
		URLs: [][]string{{
			"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.medium-onlydomains.txt", // the author's own copies
			"https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/wildcard/tif.medium-onlydomains.txt",
			"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt"}}},
	{ID: "files", Name: "Malware files", Of: "files", Least: 10000, Ask: true,
		What: "Fingerprints (SHA-256) of files that were spread as malware lately.",
		Home: "https://github.com/romainmarcoux/malicious-hash", Terms: "Collected by Romain Marcoux, for the most part from abuse.ch. abuse.ch's data is free for use that isn't commercial; a company should ask them first.",
		URLs: [][]string{{"https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt"}, {"https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt"}}},
}

func ByID(id string) *List {
	for _, l := range Lists {
		if l.ID == id {
			return l
		}
	}
	return nil
}

// Known are the entries of one list, sorted. Of sites and files only a number is kept.
type Known struct {
	ID    string
	addrs []netip.Addr
	nets  []netip.Prefix
	bits  []int
	sites []uint64
	files []uint64
}

func (k *Known) Count() int { return len(k.addrs) + len(k.nets) + len(k.sites) + len(k.files) }

// mix is FNV-1a: with half a million entries two names get the same number once in 10^13 times.
func mix(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := range len(s) {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	return h
}

// Site makes a name comparable, or gives "".
func Site(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
	if len(s) < 4 || len(s) > 253 || !strings.Contains(s, ".") || strings.Contains(s, "..") {
		return ""
	}
	letter := false
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 0x80:
			letter = true
		case c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_':
		default:
			return ""
		}
	}
	if !letter {
		return ""
	}
	return s
}

// File takes a SHA-256, SHA-1 or MD5 as text. A SHA-256 may be cut to its first half:
// that is what Watch keeps of the files in a folder.
func File(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if n := len(s); n != 32 && n != 40 && n != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s[:32]
}

// add takes one entry of a list as it is written there. False: it isn't one.
func (k *Known) add(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if p.Bits() < 8 || !p.IsValid() {
			return false
		}
		k.nets = append(k.nets, p)
		return true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		k.addrs = append(k.addrs, a.Unmap().WithZone(""))
		return true
	}
	if f := File(s); f != "" {
		k.files = append(k.files, mix(f))
		return true
	}
	if i := strings.Index(s, "://"); i > 0 { // of a link only the site counts
		s, _, _ = strings.Cut(s[i+3:], "/")
		s, _, _ = strings.Cut(s, ":")
	}
	if d := Site(strings.TrimPrefix(s, "*.")); d != "" {
		k.sites = append(k.sites, mix(d))
		return true
	}
	return false
}

func (k *Known) sort() {
	slices.SortFunc(k.addrs, netip.Addr.Compare)
	k.addrs = slices.Compact(k.addrs)
	slices.SortFunc(k.nets, comparePrefix)
	k.nets = slices.Compact(k.nets)
	k.bits = nil
	for _, p := range k.nets {
		if !slices.Contains(k.bits, p.Bits()) {
			k.bits = append(k.bits, p.Bits())
		}
	}
	for _, l := range []*[]uint64{&k.sites, &k.files} {
		slices.Sort(*l)
		*l = slices.Clip(slices.Compact(*l))
	}
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// Read reads a list: one entry a line, or one JSON object with "cidr" a line. An entry of
// the wrong kind isn't believed.
func Read(l *List, r io.Reader) (*Known, error) {
	k := &Known{ID: l.ID}
	in := bufio.NewScanner(r)
	in.Buffer(make([]byte, 64<<10), 1<<20)
	lines := 0
	for in.Scan() {
		b := bytes.TrimSpace(in.Bytes())
		if len(b) == 0 || b[0] == '#' || b[0] == ';' {
			continue
		}
		lines++
		s := string(b)
		if b[0] == '{' {
			var x struct{ CIDR string }
			if json.Unmarshal(b, &x) != nil || x.CIDR == "" {
				continue // the last line says when it was made
			}
			s = x.CIDR
		} else {
			s, _, _ = strings.Cut(s, "\t")
			s, _, _ = strings.Cut(s, " ")
		}
		k.add(s)
	}
	if err := in.Err(); err != nil {
		return nil, err
	}
	switch l.Of {
	case "addresses":
		k.sites, k.files = nil, nil
	case "sites":
		k.addrs, k.nets, k.files = nil, nil, nil
	case "files":
		k.addrs, k.nets, k.sites = nil, nil, nil
	}
	k.sort()
	if k.Count() < l.Least || k.Count()*2 < lines {
		return nil, errors.New("what came isn't the list")
	}
	return k, nil
}

// Typed reads what a person wrote: an entry a line, with a remark after a # or a space.
func Typed(id, text string) (k *Known, wrong []string) {
	k = &Known{ID: id}
	for s := range strings.SplitSeq(text, "\n") {
		s, _, _ = strings.Cut(s, "#")
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		first := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' })
		if len(first) == 0 || !k.add(first[0]) {
			wrong = append(wrong, s)
		}
	}
	k.sort()
	return
}

func (k *Known) addr(a netip.Addr) bool {
	if _, ok := slices.BinarySearchFunc(k.addrs, a, netip.Addr.Compare); ok {
		return true
	}
	for _, n := range k.bits {
		if n > a.BitLen() {
			continue
		}
		if p, err := a.Prefix(n); err == nil {
			if _, ok := slices.BinarySearchFunc(k.nets, p, comparePrefix); ok {
				return true
			}
		}
	}
	return false
}

// site finds the name itself or a name it is under: a.b.example for b.example.
func (k *Known) site(s string) bool {
	if len(k.sites) == 0 {
		return false
	}
	for {
		if _, ok := slices.BinarySearch(k.sites, mix(s)); ok {
			return true
		}
		i := strings.IndexByte(s, '.')
		if i < 0 || !strings.Contains(s[i+1:], ".") {
			return false
		}
		s = s[i+1:]
	}
}

// Set is everything that is used now. It never changes, so it needs no lock.
type Set struct {
	lists []*Known
	never *Known
}

// common are names and addresses that everybody uses. A list that has one is wrong.
var common, _ = Typed("", `8.8.8.8
8.8.4.4
1.1.1.1
1.0.0.1
9.9.9.9
208.67.222.222
208.67.220.220`)

var commonSites = map[string]bool{"google.com": true, "microsoft.com": true, "windowsupdate.com": true, "windows.com": true, "live.com": true, "office.com": true, "apple.com": true, "icloud.com": true,
	"github.com": true, "githubusercontent.com": true, "amazonaws.com": true, "cloudflare.com": true, "facebook.com": true, "youtube.com": true, "gstatic.com": true, "googleapis.com": true, "akamaiedge.net": true}

func NewSet(lists []*Known, never *Known) *Set {
	if never == nil {
		never = &Known{}
	}
	return &Set{lists: lists, never: never}
}

func (s *Set) Empty() bool { return s == nil || len(s.lists) == 0 }

// Addr gives the lists an address is on. Addresses inside a network are only on a
// person's own list.
func (s *Set) Addr(text string) (on []string) {
	if s.Empty() || text == "" {
		return
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return
	}
	a = a.Unmap().WithZone("")
	inside := !a.IsGlobalUnicast() || a.IsPrivate()
	if s.never.addr(a) {
		return
	}
	for _, k := range s.lists {
		if k.ID == Own || !inside && !common.addr(a) {
			if k.addr(a) {
				on = append(on, k.ID)
			}
		}
	}
	return
}

func (s *Set) Site(text string) (on []string) {
	if s.Empty() {
		return
	}
	d := Site(text)
	if d == "" || s.never.site(d) {
		return
	}
	for _, k := range s.lists {
		if k.ID != Own && commonSites[d] {
			continue
		}
		if k.site(d) {
			on = append(on, k.ID)
		}
	}
	return
}

func (s *Set) File(text string) (on []string) {
	if s.Empty() {
		return
	}
	f := File(text)
	if f == "" {
		return
	}
	n := mix(f)
	if _, ok := slices.BinarySearch(s.never.files, n); ok {
		return
	}
	for _, k := range s.lists {
		if _, ok := slices.BinarySearch(k.files, n); ok {
			on = append(on, k.ID)
		}
	}
	return
}

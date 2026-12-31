// Package update is what an update of the agents looks like: a list with the sum of
// every agent of one version, signed with the Elucetic release key. Watch only passes it
// on. Whoever breaks into Watch can't make one, and so can't run anything on the devices.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Key is the public half of the release key, the same as in Elucetic Launcher/update.go.
var Key = "uDI3PfHDpjvMIY1FVl3BO4Aah2xcsgRsnD1ak2risFQ="

// ListFile is the list, in dist and on the way to an agent. Its signature has .sig behind the name.
const ListFile = "agents.txt"

const begins = "Elucetic agents "

var (
	reVersion = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	reLine    = regexp.MustCompile(`^([a-z0-9]+-[a-z0-9]+) ([0-9a-f]{64})$`)
)

// List writes the list. The first line keeps the signature from meaning anything else.
func List(version string, agents map[string][]byte) []byte {
	var l []string
	for arch, b := range agents {
		l = append(l, fmt.Sprintf("%s %x", arch, sha256.Sum256(b)))
	}
	slices.Sort(l)
	return []byte(begins + version + "\n" + strings.Join(l, "\n") + "\n")
}

// Signed is a list whose signature is right.
type Signed struct {
	Version string
	sums    map[string]string
}

// Open checks the signature, and only then reads the list.
func Open(list, sig []byte) (*Signed, error) {
	pub, err := base64.StdEncoding.DecodeString(Key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the built-in release key is damaged")
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(list) > 64<<10 || !ed25519.Verify(pub, list, s) {
		return nil, errors.New("the update isn't signed with the Elucetic release key")
	}
	lines := strings.Split(strings.TrimSuffix(string(list), "\n"), "\n")
	v, ok := strings.CutPrefix(lines[0], begins)
	if !ok || !reVersion.MatchString(v) {
		return nil, errors.New("the update's list can't be read")
	}
	out := &Signed{v, map[string]string{}}
	for _, l := range lines[1:] {
		m := reLine.FindStringSubmatch(l)
		if m == nil || out.sums[m[1]] != "" {
			return nil, errors.New("the update's list can't be read")
		}
		out.sums[m[1]] = m[2]
	}
	return out, nil
}

// Check says whether this is the agent of the list for that kind of computer.
func (s *Signed) Check(arch string, agent []byte) error {
	sum := sha256.Sum256(agent)
	if s.sums[arch] == "" || s.sums[arch] != hex.EncodeToString(sum[:]) {
		return errors.New("the update didn't arrive in one piece")
	}
	return nil
}

// Newer: is version a newer than b? No for anything that isn't a version.
func Newer(a, b string) bool {
	if !reVersion.MatchString(a) || !reVersion.MatchString(b) {
		return false
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

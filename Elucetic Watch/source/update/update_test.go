package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestOnlyWhatIsSigned(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	was := Key
	Key = base64.StdEncoding.EncodeToString(pub)
	defer func() { Key = was }()
	sign := func(k ed25519.PrivateKey, b []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(k, b)) + "\n")
	}
	l := List("0.19.0", map[string][]byte{"windows-amd64": []byte("w"), "linux-arm64": []byte("l")})
	s, err := Open(l, sign(key, l))
	if err != nil || s.Version != "0.19.0" {
		t.Fatal(s, err)
	}
	if s.Check("windows-amd64", []byte("w")) != nil || s.Check("windows-amd64", []byte("l")) == nil || s.Check("linux-amd64", []byte("w")) == nil || s.Check("", nil) == nil {
		t.Error("the wrong agent passes")
	}
	bent := []byte(strings.Replace(string(l), "0.19.0", "0.99.0", 1))
	for name, c := range map[string][2][]byte{"another key": {l, sign(other, l)}, "bent": {bent, sign(key, l)}, "none": {l, nil}, "rubbish": {l, []byte("x")}} {
		if _, err := Open(c[0], c[1]); err == nil {
			t.Error(name, "passes")
		}
	}
	for _, x := range []string{`{"format":1,"version":"3.3.1"}`, "Elucetic agents 1\n", "Elucetic agents 1.2.3\nwindows-amd64 zz\n", string(l) + "windows-amd64 " + strings.Repeat("0", 64) + "\n"} {
		if _, err := Open([]byte(x), sign(key, []byte(x))); err == nil {
			t.Error("signed for something else, or damaged:", x)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.19.0", "0.18.9", true}, {"0.18.10", "0.18.9", true}, {"1.0.0", "0.99.99", true}, {"0.19.0", "0.19.0", false}, {"0.18.9", "0.19.0", false}, {"0.19.0", "dev", false}, {"", "0.1.0", false}, {"9.9.9-x", "0.1.0", false}} {
		if Newer(c.a, c.b) != c.want {
			t.Error(c)
		}
	}
}

// The agents here and Elucetic itself have to trust the same key.
func TestSameKeyAsElucetic(t *testing.T) {
	b, err := os.ReadFile("../../../Elucetic Launcher/update.go")
	if err != nil {
		t.Skip(err)
	}
	if !strings.Contains(string(b), `"`+Key+`"`) {
		t.Error("the release key is another one than in Elucetic Launcher/update.go")
	}
}

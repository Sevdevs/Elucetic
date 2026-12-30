// Run on Windows, or under Wine.
package win

import "testing"

func TestProtect(t *testing.T) {
	a, err := Protect([]byte("secret"))
	if err != nil || string(a) == "secret" {
		t.Fatal(err)
	}
	b, err := Unprotect(a)
	if err != nil || string(b) != "secret" {
		t.Fatal(err, b)
	}
	a[len(a)-3] ^= 1
	if _, err := Unprotect(a); err == nil {
		t.Error("changed data was opened")
	}
}

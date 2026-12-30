package guard

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// With the real firewall of this computer: GUARD_REAL=yes, as root.
func TestRealFirewall(t *testing.T) {
	if os.Getenv("GUARD_REAL") == "" {
		t.Skip("GUARD_REAL isn't set")
	}
	now := time.Now()
	if err := Put([]Entry{{"203.0.113.9", now.Add(time.Hour)}, {"2001:db8::1", now.Add(time.Hour)}}, now); err != nil {
		t.Fatal(err)
	}
	b, _ := exec.Command("nft", "list", "table", "inet", "elucetic").CombinedOutput()
	if !strings.Contains(string(b), "203.0.113.9") || !strings.Contains(string(b), "2001:db8::1") {
		t.Errorf("%s", b)
	}
	if err := Put(nil, now); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command("nft", "list", "table", "inet", "elucetic").CombinedOutput(); err == nil {
		t.Errorf("still there: %s", b)
	}
}

package threat

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func set(t *testing.T, own, never string) *Set {
	t.Helper()
	l := func(id, of string, least int, text string) *Known {
		k, err := Read(&List{ID: id, Of: of, Least: least}, strings.NewReader(text))
		if err != nil {
			t.Fatal(id, err)
		}
		return k
	}
	o, wrong := Typed(Own, own)
	n, wrong2 := Typed("", never)
	if len(wrong)+len(wrong2) > 0 {
		t.Fatal(wrong, wrong2)
	}
	return NewSet([]*Known{
		l("networks", "addresses", 1, "{\"cidr\":\"203.0.112.0/22\",\"sblid\":\"SBL1\",\"rir\":\"apnic\"}\n{\"cidr\":\"2001:db8:5::/48\"}\n{\"type\":\"metadata\",\"records\":2,\"copyright\":\"x\"}\n"),
		l("attackers", "addresses", 1, "# a remark\n198.51.100.7\n198.51.100.9\t4\n8.8.8.8\n10.0.0.5\n"),
		l("sites", "sites", 1, "# Title\nevil.example\nbad.co.uk\ngithub.com\n"),
		l("files", "files", 1, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n"), o}, n)
}

func TestSet(t *testing.T) {
	s := set(t, "192.168.1.77 the old printer\nhttps://sub.mine.example:8080/x?y # a link\n44d88612fea8a8f36de82e1278abb02f", "198.51.100.9\nfine.evil.example")
	for in, want := range map[string]string{
		"203.0.113.5": "networks", "203.0.116.1": "", "2001:db8:5::9": "networks", "::ffff:203.0.113.5": "networks",
		"198.51.100.7": "attackers", "198.51.100.9": "", "8.8.8.8": "", "10.0.0.5": "", "192.168.1.77": "own", "192.168.1.78": "", "": "", "x": "", "127.0.0.1": "",
	} {
		if got := strings.Join(s.Addr(in), " "); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"evil.example": "sites", "WWW.Evil.Example.": "sites", "a.b.evil.example": "sites", "notevil.example": "", "example": "", "fine.evil.example": "", "x.fine.evil.example": "",
		"co.uk": "", "good.co.uk": "", "bad.co.uk": "sites", "github.com": "", "sub.mine.example": "own", "mine.example": "", "1.2.3.4": "", "a b.evil.example": "",
	} {
		if got := strings.Join(s.Site(in), " "); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F": "files", "275a021bbfb6489e54d471899f7db9d1": "files", "44d88612fea8a8f36de82e1278abb02f": "own", "44d88612": "", "zz": "",
	} {
		if got := strings.Join(s.File(in), " "); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	var none *Set
	if none.Addr("203.0.113.5") != nil || none.Site("evil.example") != nil || none.File("44d88612fea8a8f36de82e1278abb02f") != nil {
		t.Error("nothing is used, and something was found")
	}
}

// A page with an error, half a list or a list of something else must not replace the good one.
func TestReadRefuses(t *testing.T) {
	l := &List{ID: "a", Of: "addresses", Least: 5}
	for _, s := range []string{"", "<html><body>Too many requests</body></html>", "1.2.3.4\n", strings.Repeat("evil.example\n", 100), "1.1.1.0\n1.1.1.2\n1.1.1.3\n1.1.1.4\n1.1.1.5\n" + strings.Repeat("what is this\n", 20)} {
		if k, err := Read(l, strings.NewReader(s)); err == nil {
			t.Errorf("%.30q was believed: %d", s, k.Count())
		}
	}
	if k, wrong := Typed(Own, "0.0.0.0/0\n1.2.3.4\nhello\n"); len(wrong) != 2 || k.Count() != 1 {
		t.Error(wrong, k.Count())
	}
}

// The real lists, when they are there: THREATS is a folder with a file for each, named <id>-<n>.
func TestRealLists(t *testing.T) {
	d := os.Getenv("THREATS")
	if d == "" {
		t.Skip("no real lists")
	}
	var ks []*Known
	for _, l := range Lists {
		var all strings.Builder
		for i := range l.URLs {
			b, _ := os.ReadFile(fmt.Sprintf("%s/%s-%d", d, l.ID, i))
			all.Write(b)
		}
		if all.Len() == 0 {
			t.Log(l.ID, "isn't there")
			continue
		}
		at := time.Now()
		k, err := Read(l, strings.NewReader(all.String()))
		if err != nil {
			t.Fatal(l.ID, err)
		}
		t.Log(l.ID, k.Count(), time.Since(at))
		ks = append(ks, k)
	}
	s := NewSet(ks, nil)
	for _, x := range []string{"google.com", "www.microsoft.com", "takealot.com", "news24.com", "fnb.co.za", "discord.com", "steampowered.com", "wikipedia.org", "whatsapp.net", "netflix.com", "claude.ai", "anthropic.com", "docker.io", "python.org", "spotify.com",
		"reddit.com", "x.com", "linkedin.com", "proton.me", "standardbank.co.za", "bing.com", "mozilla.org", "ubuntu.com", "debian.org", "golang.org", "npmjs.com", "pypi.org", "cloudflare-dns.com", "epicgames.com", "roblox.com", "nvidia.com", "amd.com", "zoom.us", "slack.com", "t.me", "telegram.org"} {
		if on := s.Site(x); len(on) > 0 {
			t.Errorf("%s is on %v", x, on)
		}
	}
	at := time.Now()
	const n = 200000
	for range n {
		s.Site("a.long.name.that.is.not.there.example")
		s.Addr("93.184.216.34")
	}
	t.Log("each pair of questions takes", time.Since(at)/n)
}

func TestIDs(t *testing.T) {
	var ids []string
	for _, l := range Lists {
		if slices.Contains(ids, l.ID) || l.ID == Own || len(l.URLs) == 0 || l.Least == 0 || !strings.HasPrefix(l.URLs[0][0], "https://") || ByID(l.ID) != l {
			t.Error(l.ID)
		}
		ids = append(ids, l.ID)
	}
}

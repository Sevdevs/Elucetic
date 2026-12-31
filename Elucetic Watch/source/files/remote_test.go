package files

import (
	"slices"
	"testing"
)

func TestRemote(t *testing.T) {
	for _, bad := range []string{`\\evil\share`, `//evil/share`, `\\?\C:\x`, `\\.\pipe\x`, `C:`, `work`, `C:\a\..\b`, `C:\a:stream`, `C:\a*`, "C:\\a\nb", `/etc`} {
		if l, err := Remote([]string{bad}, true); err == nil {
			t.Error("windows takes", bad, l)
		}
	}
	for _, bad := range []string{"/", "etc", "/proc/1", "/dev", "/a/../b", `C:\x`, "/a\x00"} {
		if l, err := Remote([]string{bad}, false); err == nil {
			t.Error("linux takes", bad, l)
		}
	}
	l, err := Remote([]string{` "D:/Work/" `, "", `d:\work\sub`, `D:\Workshop`, `D:\work`}, true)
	if err != nil || !slices.Equal(l, []string{`D:\Work`, `D:\Workshop`}) {
		t.Error(l, err)
	}
	if l, err = Remote([]string{"/srv/a/", "/srv/a/b", "/srv/A"}, false); err != nil || !slices.Equal(l, []string{"/srv/a", "/srv/A"}) {
		t.Error(l, err)
	}
	var many []string
	for i := range MaxRoots + 1 {
		many = append(many, "/srv/"+string(rune('a'+i)))
	}
	if _, err := Remote(many, false); err == nil {
		t.Error("too many")
	}
}

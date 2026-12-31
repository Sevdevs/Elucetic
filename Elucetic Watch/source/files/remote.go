package files

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	reDrive  = regexp.MustCompile(`^[A-Za-z]:\\[^<>"|?*\x00-\x1f]*$`)
	reUnix   = regexp.MustCompile(`^/[^\x00-\x1f]+$`)
	reNoFile = regexp.MustCompile(`^/(proc|sys|dev|run)(/|$)`)
)

// Remote checks a list of folders that Watch sends to another computer. Both sides do. Only
// folders on that computer's own disks: a path such as \\server\share would have it sign in
// to a server of somebody else's choice.
func Remote(l []string, windows bool) (out []string, err error) {
	for _, p := range l {
		if p = strings.Trim(strings.TrimSpace(p), `"`); p == "" {
			continue
		}
		if windows {
			p = strings.ReplaceAll(p, "/", `\`)
			if !reDrive.MatchString(p) || strings.Contains(p[2:], ":") {
				return nil, fmt.Errorf(`%s isn't a folder on a disk of that PC, such as D:\Work`, p)
			}
		} else if !reUnix.MatchString(p) || reNoFile.MatchString(p) {
			return nil, fmt.Errorf("%s isn't a folder that can be watched, such as /srv/work", p)
		}
		sep := map[bool]string{true: `\`, false: "/"}[windows]
		for _, part := range strings.Split(p, sep) {
			if part == ".." || part == "." {
				return nil, errors.New("write the whole path, without dots")
			}
		}
		for strings.Contains(p, sep+sep) {
			p = strings.ReplaceAll(p, sep+sep, sep)
		}
		if len(p) > 3 || !windows {
			p = strings.TrimSuffix(p, sep)
		}
		if len(p) > 400 || p == "" {
			return nil, errors.New("that path is too long, or the whole disk")
		}
		out = append(out, p)
	}
	if out = Join(sepOf(windows), out); len(out) > MaxRoots {
		return nil, fmt.Errorf("%d folders at most", MaxRoots)
	}
	return out, nil
}

func sepOf(windows bool) string {
	if windows {
		return `\`
	}
	return "/"
}

// Join puts lists together. A folder inside another one of them is watched already.
func Join(sep string, lists ...[]string) (out []string) {
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	in := func(a, b string) bool { // b is inside a
		a = strings.TrimSuffix(a, sep) + sep
		if sep == `\` {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		return strings.HasPrefix(b, a)
	}
	for i, p := range all {
		keep := true
		for j, o := range all {
			same := p == o || sep == `\` && strings.EqualFold(p, o)
			if i != j && (in(o, p) || same && j < i) {
				keep = false
			}
		}
		if keep {
			out = append(out, p)
		}
	}
	return out
}

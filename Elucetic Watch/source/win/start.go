package win

import (
	"regexp"
	"strings"

	"elucetic-watch/files"
)

// Said is a change in what starts by itself, or in a file that decides something for
// the whole PC, in words.
type Said struct {
	Path, Act, New, Old, Msg string
}

// Say puts changes in words. Names of settings start with HKLM\ or HKCU\ and end with
// the value's name; everything else is a file.
func Say(cs []files.Change) (out []Said) {
	for _, c := range cs {
		s := Said{Path: c.Path, Act: c.Act, New: c.New, Old: c.Old}
		name := c.Path[strings.LastIndexAny(c.Path, `\/`)+1:]
		low := strings.ToLower(c.Path)
		switch {
		case strings.HasPrefix(c.Path, "HK"):
			switch {
			case strings.Contains(low, `\run\`) || strings.Contains(low, `\runonce\`):
				switch c.Act {
				case files.Added:
					s.Msg = name + " now starts by itself at sign-in: " + c.New
				case files.Changed:
					if sameProgram(c.Old, c.New) { // an update that moved to a new folder
						s.Act = "updated"
						s.Msg = name + " was updated, and still starts by itself at sign-in: " + c.New
						break
					}
					s.Msg = name + " starts something else by itself at sign-in: " + c.New + " (it was " + c.Old + ")"
				default:
					s.Msg = name + " doesn't start by itself any more: " + c.Old
				}
			default:
				switch c.Act {
				case files.Deleted:
					s.Msg = "The Windows setting " + c.Path + " was removed. It was " + c.Old
				case files.Added:
					s.Msg = "The Windows setting " + c.Path + " was made: " + c.New
				default:
					s.Msg = "The Windows setting " + c.Path + " was changed to " + c.New + " (it was " + c.Old + ")"
				}
			}
		case c.New == same:
			s.Msg = c.Path + " was replaced by a command window: anybody at the sign-in screen can open it"
		case c.Old == same:
			s.Msg, s.Act = c.Path+" is itself again", "updated"
		default:
			s.New, s.Old = "", "" // only sums
			s.Msg = c.Path + " was " + c.Act
			if strings.Contains(low, `\start menu\programs\startup\`) && c.Act != files.Deleted {
				s.Msg += ": it starts by itself at sign-in"
			}
		}
		out = append(out, s)
	}
	return
}

// same is what a program of the sign-in screen "says" when it is a copy of a command window.
const same = "a command window"

var reNumbers = regexp.MustCompile(`(?i)\{[0-9a-f-]+\}|\d+(?:[._]\d+)*`)

func sameProgram(a, b string) bool {
	f := func(s string) string { return strings.ToLower(reNumbers.ReplaceAllString(s, "#")) }
	return f(a) == f(b)
}

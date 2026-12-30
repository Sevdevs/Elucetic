package sigma

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestYAML(t *testing.T) {
	for in, want := range map[string]string{
		"a: b\nc:\n  - d\n  - 'e''f'\n  - \"g\\\\h\\x41\"\n":    `{"a":"b","c":["d","e'f","g\\hA"]}`,
		"a:\n- b: 1\n  c: 2\n- d:\n    - x\n":                   `{"a":[{"b":"1","c":"2"},{"d":["x"]}]}`,
		"a: |\n  one\n    two\n\n  three\nb: >\n  one\n  two\n": `{"a":"one\n  two\n\nthree\n","b":"one two\n"}`,
		"a: [x, 'y, z', {b: c}]\nd: null\ne:\nf: ''\n":          `{"a":["x","y, z",{"b":"c"}],"d":null,"e":null,"f":""}`,
		"a: b # not this\nc: 'x # y'\nd: C:\\x#y\n":             `{"a":"b","c":"x # y","d":"C:\\x#y"}`,
		"a: long\n  text\nb: http://x/y: z\n":                   `{"a":"long text","b":"http://x/y: z"}`,
		"A|contains|all:\n    - ' -a '\n    - '*'\n":            `{"A|contains|all":[" -a ","*"]}`,
		"a:\n    - - x\n      - y\n":                            `{"a":[["x","y"]]}`,
	} {
		d, err := readYAML(in)
		if err != nil || len(d) != 1 {
			t.Errorf("%q: %v %v", in, d, err)
			continue
		}
		if b, _ := json.Marshal(d[0]); string(b) != want {
			t.Errorf("%q\n got %s\nwant %s", in, b, want)
		}
	}
	for _, in := range []string{"a: 'x", "a: [x", "a: &b c", "a: b\n   c: d", "a: 1\na: 2", "\ta: b", `a: "\q"`, `a: "\x4"`, "a: !!python/object x", "a:\n  - b\n c: d", strings.Repeat("- ", 100) + "x", "a: " + strings.Repeat("[", 50)} {
		if d, err := readYAML(in); err == nil {
			t.Errorf("%q was read as %v", in, d)
		}
	}
}

func FuzzYAML(f *testing.F) {
	f.Add("a: b\nc:\n  - d\n")
	f.Add("a: |\n  x\nb: ['c', \"d\\x41\"]\n")
	f.Add("a: {b: c}\n---\n- - x\n")
	f.Fuzz(func(t *testing.T, s string) { _, _ = readYAML(s) })
}

// Against another reader, with every rule there is: SIGMA_DIR holds the rules and
// x.yml.json beside each what PyYAML makes of it.
func TestYAMLAgainstPython(t *testing.T) {
	dir := os.Getenv("SIGMA_DIR")
	if dir == "" {
		t.Skip("SIGMA_DIR isn't set")
	}
	n := 0
	_ = filepath.WalkDir(dir, func(p string, _ os.DirEntry, _ error) error {
		if !strings.HasSuffix(p, ".yml") {
			return nil
		}
		b, _ := os.ReadFile(p)
		j, err := os.ReadFile(p + ".json")
		if err != nil {
			return nil
		}
		var want []any
		_ = json.Unmarshal(j, &want)
		got, err := readYAML(string(b))
		if n++; err != nil {
			t.Errorf("%s: %v", p, err)
		} else if !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			i := 0
			for i < len(g) && i < len(w) && g[i] == w[i] {
				i++
			}
			t.Errorf("%s\n got %.200s\nwant %.200s", p, g[max(0, i-30):], w[max(0, i-30):])
		}
		return nil
	})
	t.Log(n, "files")
}

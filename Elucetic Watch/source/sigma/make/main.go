// Makes the rules that come with Watch from an unpacked release of SigmaHQ
// (sigma_all_rules.zip): the ones Watch has a log for, from medium up.
//
//	go run ./sigma/make rules.gz folder "r2026-07-09"
package main

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"elucetic-watch/sigma"
)

func main() {
	var all []map[string]any
	left := map[string]int{}
	must(filepath.WalkDir(os.Args[2], func(p string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, ".yml") {
			return err
		}
		b, err := os.ReadFile(p)
		must(err)
		ms, err := sigma.Read(string(b))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for _, m := range ms {
			r, err := sigma.Compile(m)
			var s sigma.Skip
			switch {
			case errors.As(err, &s):
				left[s.Why]++
				continue
			case err != nil:
				return fmt.Errorf("%s: %w", p, err)
			case r.Level < sigma.Medium:
				left["only informational or low"]++
				continue
			}
			for k := range m {
				switch k {
				case "id", "title", "description", "author", "status", "level", "tags", "references", "falsepositives", "logsource", "detection":
				default:
					delete(m, k)
				}
			}
			all = append(all, m)
		}
		return nil
	}))
	sort.Slice(all, func(i, j int) bool { return all[i]["id"].(string) < all[j]["id"].(string) })
	f, err := os.Create(os.Args[1])
	must(err)
	z, _ := gzip.NewWriterLevel(f, 9)
	must(json.NewEncoder(z).Encode(map[string]any{"release": os.Args[3], "rules": all}))
	must(z.Close())
	must(f.Close())
	fmt.Println(len(all), "rules; left out:", left)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

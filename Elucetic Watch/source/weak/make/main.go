// Makes the list that comes with Watch, from files with the database: the ones NVD publishes
// (nvdcve-2.0-2026.json.gz) or those of its mirror on GitHub (CVE-2026.json.xz, unpacked by xz).
package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"elucetic-watch/weak"
)

func main() {
	l, all := weak.List{}, 0
	for _, f := range os.Args[2:] {
		var r io.Reader
		var c *exec.Cmd
		if strings.HasSuffix(f, ".xz") {
			c = exec.Command("xz", "-dc", f)
			r, _ = c.StdoutPipe()
			must(c.Start())
		} else {
			o, err := os.Open(f)
			must(err)
			r, err = gzip.NewReader(o)
			must(err)
		}
		n, err := weak.Read(r, func(h weak.Hole) { l[h.Prog] = append(l[h.Prog], h) }, nil)
		must(err)
		if c != nil {
			must(c.Wait())
		}
		all += n
	}
	o, err := os.Create(os.Args[1])
	must(err)
	must(l.Write(o))
	must(o.Close())
	kept := 0
	for _, h := range l {
		kept += len(h)
	}
	fmt.Println(all, "read,", kept, "kept for", len(l), "programs")
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

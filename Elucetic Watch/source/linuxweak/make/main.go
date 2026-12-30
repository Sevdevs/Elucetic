// Makes the list of weaknesses in Ubuntu's packages that comes with Watch, from the folder
// osv/usn of github.com/canonical/ubuntu-security-notices.
//
//	go run ./linuxweak/make linuxweak/list.gz folder 22.04 24.04 26.04
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"elucetic-watch/linuxweak"
)

func main() {
	l, out := linuxweak.Linux{}, linuxweak.Linux{}
	fs, _ := filepath.Glob(filepath.Join(os.Args[2], "USN-*.json"))
	for _, f := range fs {
		b, err := os.ReadFile(f)
		if err == nil {
			err = l.Notice(b)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, f, err)
			os.Exit(1)
		}
	}
	for _, r := range os.Args[3:] {
		out["ubuntu:"+r] = l["ubuntu:"+r]
		fmt.Println(r, len(out["ubuntu:"+r]), "packages")
	}
	o, err := os.Create(os.Args[1])
	if err == nil {
		if err = out.Write(o); err == nil {
			err = o.Close()
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(len(fs), "notices,", out.Count(), "weaknesses")
}

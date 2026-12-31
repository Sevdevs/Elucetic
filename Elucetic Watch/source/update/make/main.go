// Command make writes dist/agents.txt, the list that is signed with the release key:
//
//	go run ./update/make 0.19.0
package main

import (
	"compress/gzip"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"elucetic-watch/update"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("which version?")
	}
	files, _ := filepath.Glob("dist/elucetic-agent-*.gz")
	agents := map[string][]byte{}
	for _, f := range files {
		r, err := os.Open(f)
		if err != nil {
			log.Fatal(err)
		}
		z, err := gzip.NewReader(r)
		if err != nil {
			log.Fatal(err)
		}
		b, err := io.ReadAll(z)
		if err != nil {
			log.Fatal(err)
		}
		_ = r.Close()
		agents[strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "elucetic-agent-"), ".gz")] = b
	}
	if err := os.WriteFile(filepath.Join("dist", update.ListFile), update.List(os.Args[1], agents), 0o644); err != nil {
		log.Fatal(err)
	}
}

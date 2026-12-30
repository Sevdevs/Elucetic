//go:build !windows

package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	dir := flag.String("data", "respond-data", "where to keep the incidents")
	flag.Parse()
	fmt.Fprintln(os.Stderr, serve(*dir, func(u string) { fmt.Println("Elucetic Respond", version, "on", u) }))
	os.Exit(1)
}

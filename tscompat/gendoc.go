//go:build ignore

// Gendoc writes docs/ref/tailscale-compat.md from the matrix.
package main

import (
	"log"
	"os"

	"github.com/juanfont/headscale/tscompat"
)

func main() {
	err := os.WriteFile("../docs/ref/tailscale-compat.md", []byte(tscompat.Markdown()), 0o644)
	if err != nil {
		log.Fatal(err)
	}
}

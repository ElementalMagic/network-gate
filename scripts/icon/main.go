// Command icon draws the netgate app icon (a shield with a check mark) as a
// 1024×1024 PNG: go run ./scripts/icon out.png
package main

import (
	"image/png"
	"os"

	"netgate/internal/icon"
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := png.Encode(f, icon.App(1024)); err != nil {
		panic(err)
	}
}

package web

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var staticAssets embed.FS

// StaticFS returns the embedded web console filesystem rooted at static/.
func StaticFS() fs.FS {
	sub, err := fs.Sub(staticAssets, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

package web

import (
	"embed"
	"io/fs"
)

//go:embed static/*
var embedded embed.FS

// StaticFS returns the embedded UI with its assets at the filesystem root.
func StaticFS() fs.FS {
	static, err := fs.Sub(embedded, "static")
	if err != nil {
		panic(err)
	}
	return static
}

package analysis

import (
	"io"
	"io/fs"

	"github.com/W-Floyd/go-unbrick/internal/carve"
	"github.com/W-Floyd/go-unbrick/internal/infile"
)

// RegisterFS makes an input path for a tree that is not on disk, such as a content
// store's objects: it browses (NewBrowser, BrowseEntry.OSPath) and compares
// (Config.A, Config.B) as a directory does. fsys's regular files must implement
// io.ReaderAt. id names an entry's content by its fs.FS name, for caches; nil, or
// "", disables caching. release forgets the path and the nodes opened under it.
func RegisterFS(name string, fsys fs.FS, id func(name string) string) (root string, release func()) {
	root, forget := infile.RegisterVirtualFS(name, fsys, id)
	return root, func() {
		forget()
		carve.ForgetRootsUnder(root)
	}
}

// RegisterReaderAt makes an input path for one file's bytes, read at random. id
// names its content for caches; "" disables caching.
func RegisterReaderAt(name string, ra io.ReaderAt, size int64, id string) (path string, release func()) {
	path, forget := infile.RegisterVirtual(name, ra, size, id)
	return path, func() {
		forget()
		carve.ForgetRootsUnder(path)
	}
}

package infile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"
)

// Virtual inputs: bytes that are not on disk presented as input paths, so code that
// takes a path (recon, browse, diff) runs on them unchanged. A file is
// "virtual:<n>/<name>", a tree's root "virtual:<n>/<name>" and its entries below it:
// names keep their extensions, which decide how some inputs are read, and Base gives
// them back.

const virtualPrefix = "virtual:"

type virtualFile struct {
	name string
	at   io.ReaderAt
	size int64
	id   string
}

type virtualTree struct {
	name string
	fsys fs.FS
	id   func(name string) string
}

var virtuals = struct {
	sync.Mutex
	next  int
	m     map[string]*virtualFile
	trees map[string]*virtualTree // by root path
}{m: map[string]*virtualFile{}, trees: map[string]*virtualTree{}}

// IsVirtual reports whether p names a file made by RegisterVirtual or an entry of a
// tree made by RegisterVirtualFS.
func IsVirtual(p string) bool { return strings.HasPrefix(p, virtualPrefix) }

// RegisterVirtual makes a path for bytes that read at random: name is what Base
// gives for it, id what Identity gives (names the content for caches; "" disables
// caching). release forgets it; use it when the work on the path is done.
func RegisterVirtual(name string, at io.ReaderAt, size int64, id string) (path string, release func()) {
	virtuals.Lock()
	defer virtuals.Unlock()
	virtuals.next++
	path = fmt.Sprintf("%s%d/%s", virtualPrefix, virtuals.next, name)
	virtuals.m[path] = &virtualFile{name: name, at: at, size: size, id: id}
	return path, func() {
		virtuals.Lock()
		delete(virtuals.m, path)
		virtuals.Unlock()
	}
}

// RegisterVirtualFS makes a directory path for fsys, named name. Its regular files
// must implement io.ReaderAt. id gives Identity for an entry by its fs.FS name; nil,
// or "", disables caching. release forgets the tree.
func RegisterVirtualFS(name string, fsys fs.FS, id func(name string) string) (root string, release func()) {
	name = path.Base(name)
	virtuals.Lock()
	defer virtuals.Unlock()
	virtuals.next++
	root = fmt.Sprintf("%s%d/%s", virtualPrefix, virtuals.next, name)
	virtuals.trees[root] = &virtualTree{name: name, fsys: fsys, id: id}
	return root, func() {
		virtuals.Lock()
		delete(virtuals.trees, root)
		virtuals.Unlock()
	}
}

func lookupVirtual(p string) (*virtualFile, bool) {
	virtuals.Lock()
	defer virtuals.Unlock()
	v, ok := virtuals.m[p]
	return v, ok
}

// lookupTree finds the tree holding p, and p's fs.FS name in it.
func lookupTree(p string) (*virtualTree, string, bool) {
	rest, ok := strings.CutPrefix(p, virtualPrefix)
	if !ok {
		return nil, "", false
	}
	n, rest, _ := strings.Cut(rest, "/")
	top, below, _ := strings.Cut(rest, "/")
	virtuals.Lock()
	t, ok := virtuals.trees[virtualPrefix+n+"/"+top]
	virtuals.Unlock()
	if !ok {
		return nil, "", false
	}
	if below == "" {
		below = "."
	}
	return t, below, fs.ValidPath(below)
}

func openVirtual(p string) (*File, error) {
	if v, ok := lookupVirtual(p); ok {
		return &File{SectionReader: io.NewSectionReader(v.at, 0, v.size), name: p}, nil
	}
	t, name, ok := lookupTree(p)
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
	f, err := t.fsys.Open(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	fi, err := f.Stat()
	if err == nil && fi.IsDir() {
		err = errors.New("is a directory")
	}
	at, ok := f.(io.ReaderAt)
	if err == nil && !ok {
		err = errors.New("does not read at random (io.ReaderAt)")
	}
	if err != nil {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	return &File{SectionReader: io.NewSectionReader(at, 0, fi.Size()), name: p, closer: f}, nil
}

func statVirtual(p string) (fs.FileInfo, error) {
	if v, ok := lookupVirtual(p); ok {
		return remoteInfo{name: v.name, size: v.size, mod: time.Time{}}, nil
	}
	t, name, ok := lookupTree(p)
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
	}
	fi, err := fs.Stat(t.fsys, name)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: p, Err: err}
	}
	if name == "." {
		return namedInfo{fi, t.name}, nil
	}
	return fi, nil
}

func readDirVirtual(p string) ([]fs.DirEntry, error) {
	t, name, ok := lookupTree(p)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: fs.ErrNotExist}
	}
	return fs.ReadDir(t.fsys, name)
}

func identityVirtual(p string) string {
	if v, ok := lookupVirtual(p); ok {
		return v.id
	}
	if t, name, ok := lookupTree(p); ok && t.id != nil {
		return t.id(name)
	}
	return ""
}

// namedInfo is a tree root's FileInfo, named for the tree rather than ".".
type namedInfo struct {
	fs.FileInfo
	name string
}

func (i namedInfo) Name() string { return i.name }

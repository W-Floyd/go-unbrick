// Package ext4fs reads an ext4 image as an fs.FS without holding it: a path
// is resolved directory by directory, so opening one file of a multi-GB
// partition reads only the blocks on its path and its own.
package ext4fs

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	ext4 "github.com/W-Floyd/go-ext4"
)

// FS is an ext4 image. Safe for concurrent use if its reader is.
type FS struct {
	r    *reader
	img  *ext4.FS
	root func() (*ext4.File, error)

	// dirs caches each directory's entries by inode. Resolving a path reads
	// every directory along it, so without this each open of a file in a large
	// directory re-reads that directory from the image, which on a remote disk
	// is the cost of a seek per block.
	dirsMu sync.Mutex
	dirs   map[uint32][]*ext4.File
}

// Open reads the superblock and group descriptors of the image at ra.
func Open(ra io.ReaderAt, size int64) (*FS, error) {
	r := &reader{ReaderAt: ra, size: size}
	img, err := ext4.Open(r, size)
	if err != nil {
		return nil, err
	}
	return &FS{r: r, img: img, root: sync.OnceValues(func() (*ext4.File, error) { return img.Lookup("") })}, nil
}

func (f *FS) entries(dir *ext4.File) ([]*ext4.File, error) {
	f.dirsMu.Lock()
	es, ok := f.dirs[dir.Inode]
	f.dirsMu.Unlock()
	if ok {
		return es, nil
	}
	done := f.r.listing()
	es, err := dir.ReadDir()
	done()
	if err != nil {
		return nil, err
	}
	f.dirsMu.Lock()
	if f.dirs == nil {
		f.dirs = map[uint32][]*ext4.File{}
	}
	f.dirs[dir.Inode] = es
	f.dirsMu.Unlock()
	return es, nil
}

// lookup resolves name to its entry, the root being a directory.
func (f *FS) lookup(name string) (*ext4.File, error) {
	e, err := f.root()
	if err != nil || name == "." {
		return e, err
	}
	for _, part := range strings.Split(name, "/") {
		if !e.IsDir {
			return nil, fs.ErrNotExist
		}
		es, err := f.entries(e)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(es, func(c *ext4.File) bool { return c.Name == part })
		if i < 0 {
			return nil, fs.ErrNotExist
		}
		e = es[i]
	}
	return e, nil
}

func (f *FS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	e, err := f.lookup(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	if e.Err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: e.Err}
	}
	info := fileInfo{path.Base(name), e}
	if e.IsDir {
		return &dirFile{fs: f, info: info}, nil
	}
	if !e.FileMode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("not a regular file or directory")}
	}
	r, err := e.Open()
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &file{r, info}, nil
}

// OpenAt is a regular file read at random. Nothing is looked up until the
// first read, so offering one per file of a large image costs nothing.
func (f *FS) OpenAt(name string) io.ReaderAt { return &lazyFile{fs: f, name: name} }

type lazyFile struct {
	fs   *FS
	name string
	once sync.Once
	f    *file
	err  error
}

func (l *lazyFile) ReadAt(p []byte, off int64) (int, error) {
	l.once.Do(func() {
		var of fs.File
		if of, l.err = l.fs.Open(l.name); l.err == nil {
			var ok bool
			if l.f, ok = of.(*file); !ok {
				l.err = &fs.PathError{Op: "open", Path: l.name, Err: errors.New("not a regular file")}
			}
		}
	})
	if l.err != nil {
		return 0, l.err
	}
	return l.f.ReadAt(p, off)
}

func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	e, err := f.lookup(name)
	if err == nil && !e.IsDir {
		err = errors.New("not a directory")
	}
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return f.readDir(e)
}

func (f *FS) readDir(dir *ext4.File) ([]fs.DirEntry, error) {
	es, err := f.entries(dir)
	if err != nil {
		return nil, err
	}
	var out []fs.DirEntry
	for _, c := range es {
		if c.IsDir || c.FileMode().IsRegular() {
			out = append(out, dirEntry{fs.FileInfoToDirEntry(fileInfo{c.Name, c})})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

type file struct {
	*io.SectionReader
	info fileInfo
}

func (f *file) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *file) Close() error               { return nil }

type dirFile struct {
	fs   *FS
	info fileInfo
	rest []fs.DirEntry
	read bool
}

func (d *dirFile) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *dirFile) Close() error               { return nil }
func (d *dirFile) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.name, Err: errors.New("is a directory")}
}

func (d *dirFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if !d.read {
		es, err := d.fs.readDir(d.info.f)
		if err != nil {
			return nil, err
		}
		d.rest, d.read = es, true
	}
	if n <= 0 {
		out := d.rest
		d.rest = nil
		return out, nil
	}
	if len(d.rest) == 0 {
		return nil, io.EOF
	}
	k := min(n, len(d.rest))
	out := d.rest[:k]
	d.rest = d.rest[k:]
	return out, nil
}

type dirEntry struct{ fs.DirEntry }

// Info fails for an entry whose inode could not be read, as in an image cut
// short.
func (d dirEntry) Info() (fs.FileInfo, error) {
	info, err := d.DirEntry.Info()
	if err == nil {
		err = info.(fileInfo).f.Err
	}
	if err != nil {
		return nil, err
	}
	return info, nil
}

type fileInfo struct {
	name string // the root's is ".", which File's is not
	f    *ext4.File
}

func (i fileInfo) Name() string       { return i.name }
func (i fileInfo) Size() int64        { return i.f.Size }
func (i fileInfo) ModTime() time.Time { return i.f.Modified }
func (i fileInfo) IsDir() bool        { return i.f.IsDir }
func (i fileInfo) Sys() any           { return nil }
func (i fileInfo) Mode() fs.FileMode  { return i.f.FileMode() }

package carve

import (
	"bytes"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"

	"github.com/W-Floyd/go-unbrick/pkg/facts"
)

// Package is what is in n, for pkg/facts to learn from. Encrypted members are read
// through once pkg/analysis.LoadSecrets has a key that opens them.
func Package(n *Node) facts.Package {
	return &pkg{root: n, seen: map[*Node]*members{}}
}

type pkg struct {
	root *Node
	mu   sync.Mutex
	seen map[*Node]*members
}

// members is a container's, whose names may hold slashes, folded into directories. A
// source release has hundreds of thousands, too many to go through for each name.
type members struct {
	files map[string]*Node
	dirs  map[string][]facts.Member // "" is the container itself
}

func (p *pkg) members(n *Node) (*members, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m, ok := p.seen[n]; ok {
		return m, nil
	}
	_, kids, err := n.Children()
	if err != nil {
		return nil, err
	}
	m := &members{files: map[string]*Node{}, dirs: map[string][]facts.Member{}}
	for _, k := range kids {
		name := strings.Trim(path.Clean("/"+k.Name), "/")
		if _, dup := m.files[name]; dup || name == "" {
			continue
		}
		m.files[name] = k
		isDir := k.IsDirNode()
		for at := name; ; {
			dir, base := path.Split(at)
			dir = strings.TrimSuffix(dir, "/")
			_, known := m.dirs[dir]
			m.dirs[dir] = append(m.dirs[dir], facts.Member{Name: base, Dir: isDir})
			if known || dir == "" {
				break
			}
			at, isDir = dir, true
		}
	}
	p.seen[n] = m
	return m, nil
}

// find is the container name leads into and what is left of name inside it: "", or a
// directory that only the names of its members show.
func (p *pkg) find(op, name string) (n *Node, dir string, err error) {
	n = p.root
	for name != "" {
		m, err := p.members(n)
		if err != nil {
			return nil, "", err
		}
		if _, ok := m.dirs[name]; ok {
			return n, name, nil
		}
		at := name
		for at != "." && m.files[at] == nil {
			at = path.Dir(at)
		}
		if at == "." {
			return nil, "", &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
		}
		n, name = m.files[at], strings.TrimPrefix(name[len(at):], "/")
	}
	return n, "", nil
}

func (p *pkg) List(name string) ([]facts.Member, error) {
	n, dir, err := p.find("list", name)
	if err != nil {
		return nil, err
	}
	m, err := p.members(n)
	if err != nil {
		return nil, err
	}
	if len(m.dirs[dir]) == 0 {
		return nil, &fs.PathError{Op: "list", Path: name, Err: fs.ErrNotExist}
	}
	return m.dirs[dir], nil
}

func (p *pkg) Open(name string) (io.ReaderAt, int64, error) {
	n, dir, err := p.find("open", name)
	if err != nil {
		return nil, 0, err
	}
	if dir != "" || n.IsDirNode() {
		return nil, 0, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if n.Size < 0 {
		b, err := n.Bytes()
		return bytes.NewReader(b), int64(len(b)), err
	}
	at, err := n.ReaderAt()
	return noClose{at}, n.Size, err
}

// noClose keeps a node's reader, which the node goes on using, from being closed.
type noClose struct{ io.ReaderAt }

package main

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/store/fsstore"

	"github.com/W-Floyd/go-unbrick/internal/carve"
	"github.com/W-Floyd/go-unbrick/internal/infile"
)

// Cache serves carve trees from a reassemble store.
type Cache struct {
	st    *fsstore.Store
	a     *reassemble.Archive
	nodes sync.Map // *carve.Node -> reassemble.Hash
	bl    blocks
}

// openCache names objects by SHA-256, the digest vendor manifests and unbrick's own hash
// cache use, so an object's name is its hash there too.
func openCache(dir string) (*Cache, error) {
	st, err := fsstore.Open(dir)
	if errors.Is(err, os.ErrNotExist) || !isStore(dir) {
		st, err = fsstore.InitWith(dir, fsstore.Settings{Hash: reassemble.HashSHA256})
	}
	if err != nil {
		return nil, err
	}
	return &Cache{st: st, a: reassemble.New(st, registry(), reassemble.WithLog(log.Printf)), bl: blocks{m: map[blockKey]*list.Element{}}}, nil
}

func isStore(dir string) bool {
	es, err := os.ReadDir(dir)
	return err == nil && len(es) > 0
}

func (c *Cache) Close() error { return errors.Join(c.a.ReleasePins(), c.a.Close(), c.st.Close()) }

func ref(p string) string {
	return fmt.Sprintf("unbrick/%x", sha256.Sum256([]byte(infile.Identity(p))))
}

func (c *Cache) Add(ctx context.Context, p string) (reassemble.Hash, error) {
	f, err := infile.Open(p)
	if err != nil {
		return reassemble.Hash{}, err
	}
	defer f.Close()
	d, err := c.a.Ingest(ctx, io.NewSectionReader(f, 0, f.Size()), reassemble.Hint{Path: infile.Base(p)})
	if err != nil {
		return d.ID, err
	}
	return d.ID, c.st.SetRef(ref(p), d.ID)
}

// Root is p's tree, without reading p.
func (c *Cache) Root(p string) (*carve.Node, error) {
	h, err := c.st.Ref(ref(p))
	if err != nil {
		return nil, err
	}
	n, err := c.a.Size(h)
	if err != nil {
		return nil, err
	}
	return c.node(infile.Base(p), h, n), nil
}

func (c *Cache) node(name string, h reassemble.Hash, size int64) *carve.Node {
	n := carve.FromReaderAt(name, &object{c: c, h: h, size: size}, size)
	c.nodes.Store(n, h)
	return n
}

// Hash is n's SHA-256, known without reading it, if n came from the store.
func (c *Cache) Hash(n *carve.Node) (reassemble.Hash, bool) {
	h, ok := c.nodes.Load(n)
	if !ok {
		return reassemble.Hash{}, false
	}
	return h.(reassemble.Hash), true
}

// Expander lists a node from the store; one the store has no members for falls through to
// carve's own expanders.
func (c *Cache) Expander() carve.Expander {
	return carve.Expander{
		Kind: "stored",
		Match: func(n *carve.Node, _ []byte) bool {
			h, ok := c.Hash(n)
			if !ok {
				return false
			}
			ms, err := c.members(h)
			return err == nil && len(ms) > 0
		},
		Expand: func(n *carve.Node) ([]*carve.Node, error) {
			h, _ := c.Hash(n)
			ms, err := c.members(h)
			if err != nil {
				return nil, err
			}
			var out []*carve.Node
			for _, m := range ms {
				out = append(out, c.node(m.name, m.h, m.size))
			}
			return out, nil
		},
	}
}

type member struct {
	name string
	h    reassemble.Hash
	size int64
}

func (c *Cache) members(h reassemble.Hash) ([]member, error) {
	var out []member
	rs, err := c.st.Recipes(h)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if r.Meta == nil || len(r.Meta.Entries) == 0 {
			continue
		}
		for _, e := range r.Meta.Entries {
			in := r.Inputs[e.Input].Ref
			if in == nil || strings.HasSuffix(e.Path, "/") { // a zip directory may carry an empty stream
				continue
			}
			m := member{e.Path, in.ID, in.Size}
			if e.Kind == "deflate" {
				if m.h, m.size, err = c.inflated(in.ID); err != nil {
					return nil, fmt.Errorf("%s: %w", e.Path, err)
				}
			}
			out = append(out, m)
		}
		break
	}
	vs, err := c.views(h, carveID, zipID, tarID)
	for _, v := range vs {
		// An empty file deflated to two bytes is an entry already.
		if v.size > 0 || !slices.ContainsFunc(out, func(m member) bool { return m.name == v.name && m.size == 0 }) {
			out = append(out, v)
		}
	}
	return out, err
}

// inflated is deflate stream h's content: what rankflate rebuilds h from, or a view of h.
func (c *Cache) inflated(h reassemble.Hash) (reassemble.Hash, int64, error) {
	rs, err := c.st.Recipes(h)
	if err != nil {
		return reassemble.Hash{}, 0, err
	}
	for _, r := range rs {
		if r.Op == rankflate.ID.String() && r.Inputs[0].Ref != nil {
			return r.Inputs[0].Ref.ID, r.Inputs[0].Ref.Size, nil
		}
	}
	vs, err := c.views(h, inflateID)
	if err == nil && len(vs) == 0 {
		err = errors.New("not inflated")
	}
	if err != nil {
		return reassemble.Hash{}, 0, err
	}
	return vs[0].h, vs[0].size, nil
}

func (c *Cache) views(h reassemble.Hash, by ...reassemble.OpID) ([]member, error) {
	vs, err := c.st.Views(h)
	if err != nil {
		return nil, err
	}
	var out []member
	for _, v := range vs {
		if !slices.ContainsFunc(by, func(id reassemble.OpID) bool { return v.By == id.String() }) {
			continue
		}
		n, err := c.a.Size(v.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, member{v.Name, v.ID, n})
	}
	return out, nil
}

const (
	blockSize = 256 << 10
	maxBlocks = 1024 // 256 MiB
)

type blockKey struct {
	h  reassemble.Hash
	at int64
}

// blocks keeps recently read blocks: parsers (DEX, say) read a few bytes at a time all
// over a file, and OpenRange checks a whole 256 KiB leaf per call.
type blocks struct {
	mu  sync.Mutex
	m   map[blockKey]*list.Element
	lru list.List
}

type block struct {
	k blockKey
	b []byte
}

func (c *Cache) block(h reassemble.Hash, at, n int64) ([]byte, error) {
	k := blockKey{h, at}
	c.bl.mu.Lock()
	if e, ok := c.bl.m[k]; ok {
		c.bl.lru.MoveToFront(e)
		c.bl.mu.Unlock()
		return e.Value.(block).b, nil
	}
	c.bl.mu.Unlock()
	rc, err := c.a.OpenRange(context.Background(), h, at, n)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b := make([]byte, n)
	if _, err := io.ReadFull(rc, b); err != nil {
		return nil, err
	}
	c.bl.mu.Lock()
	defer c.bl.mu.Unlock()
	if _, ok := c.bl.m[k]; !ok {
		c.bl.m[k] = c.bl.lru.PushFront(block{k, b})
		for c.bl.lru.Len() > maxBlocks {
			e := c.bl.lru.Back()
			delete(c.bl.m, e.Value.(block).k)
			c.bl.lru.Remove(e)
		}
	}
	return b, nil
}

// object reads a stored object at random.
type object struct {
	c    *Cache
	h    reassemble.Hash
	size int64
}

func (o *object) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) && off < o.size {
		at := off / blockSize * blockSize
		b, err := o.c.block(o.h, at, min(blockSize, o.size-at))
		if err != nil {
			return n, err
		}
		k := copy(p[n:], b[off-at:])
		n, off = n+k, off+int64(k)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

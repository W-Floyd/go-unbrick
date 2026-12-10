package infile

import (
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// counters holds, per local path, what reads of it are counted into: a host shows progress through work that
// opens containers, which reads its input at random and never as a stream it could wrap itself.
var counters = struct {
	sync.Mutex
	m map[string]*atomic.Int64
}{m: map[string]*atomic.Int64{}}

// CountReads counts the bytes read from local file p by every File opened for it until stop. A File opened
// before the call is not counted.
func CountReads(p string) (read func() int64, stop func()) {
	p = filepath.Clean(p)
	c := new(atomic.Int64)
	counters.Lock()
	counters.m[p] = c
	counters.Unlock()
	return c.Load, func() {
		counters.Lock()
		if counters.m[p] == c {
			delete(counters.m, p)
		}
		counters.Unlock()
	}
}

func counterFor(p string) *atomic.Int64 {
	counters.Lock()
	defer counters.Unlock()
	return counters.m[filepath.Clean(p)]
}

type countedReaderAt struct {
	r io.ReaderAt
	n *atomic.Int64
}

func (c countedReaderAt) ReadAt(b []byte, off int64) (int, error) {
	k, err := c.r.ReadAt(b, off)
	c.n.Add(int64(k))
	return k, err
}

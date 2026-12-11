// Package deflseek reads a raw DEFLATE stream at random without holding its
// output: a forward pass records a checkpoint (block boundary bit offset and
// the 32 KiB of history before it) every Every bytes of output, and a read
// resumes from the checkpoint before it. The pass is lazy, going only as far as
// reads have reached, so a multi-GiB member costs its checkpoints and a few
// decoded intervals rather than its size.
package deflseek

import (
	"bytes"
	"compress/flate"
	"container/list"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/W-Floyd/go-unbrick/internal/inflate"
)

// Tuning; variables so tests can scale them down.
var (
	// Every is the output between checkpoints: what a cold read decodes at most,
	// give or take one block. Each checkpoint holds a compressed 32 KiB window.
	Every int64 = 4 << 20
	// CacheBytes bounds the decoded intervals kept per reader. Filesystem
	// metadata is read in small scattered pieces, often from one interval.
	// Hashing every file of an 11 GiB ext4 image took 51 s at 32 MiB, 39 s at
	// 128 MiB and 36 s at 512 MiB.
	CacheBytes int64 = 128 << 20
)

type checkpoint struct {
	bit, out int64
	win      []byte // flate-compressed history; nil at the stream start
}

// ReaderAt is the decoded stream at random. Safe for concurrent use; reads are
// served one at a time.
type ReaderAt struct {
	r    io.ReaderAt
	size int64

	mu      sync.Mutex
	cps     []checkpoint
	front   *inflate.Decoder // forward pass; nil once it reached the end
	pending []byte           // output of front since the last checkpoint
	err     error            // sticky failure of the forward pass

	lru   list.List // of *interval, most recent first
	byIdx map[int]*list.Element
	held  int64
}

type interval struct {
	i    int
	data []byte
}

// New reads the deflate stream in r[start:end], which decodes to size bytes.
func New(r io.ReaderAt, start, end, size int64) *ReaderAt {
	sr := io.NewSectionReader(r, start, end-start)
	s := &ReaderAt{r: sr, size: size, cps: []checkpoint{{}}, byIdx: map[int]*list.Element{}}
	s.front = inflate.NewExact(sr, 0, nil)
	s.front.OnBoundary = func(bit, out int64) {
		if out-s.cps[len(s.cps)-1].out >= Every && out < s.size {
			s.cps = append(s.cps, checkpoint{bit: bit, out: out, win: deflateWin(s.front.Window())})
		}
	}
	return s
}

// Size is the decoded length.
func (s *ReaderAt) Size() int64 { return s.size }

func (s *ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("deflseek: negative offset")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for n < len(p) && off < s.size {
		i, data, err := s.intervalAt(off)
		if err != nil {
			return n, err
		}
		k := copy(p[n:], data[off-s.cps[i].out:])
		n += k
		off += int64(k)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// intervalAt is the decoded interval holding off, which must be below size.
func (s *ReaderAt) intervalAt(off int64) (int, []byte, error) {
	for {
		i := sort.Search(len(s.cps), func(j int) bool { return s.cps[j].out > off }) - 1
		if el, ok := s.byIdx[i]; ok {
			s.lru.MoveToFront(el)
			return i, el.Value.(*interval).data, nil
		}
		if i < len(s.cps)-1 || s.front == nil {
			data, err := s.decode(i)
			if err != nil {
				return 0, nil, err
			}
			s.keep(i, data)
			return i, data, nil
		}
		if err := s.advance(); err != nil {
			return 0, nil, err
		}
	}
}

// advance runs the forward pass through the last interval, to the next
// checkpoint or the end, and keeps what it decoded.
func (s *ReaderAt) advance() error {
	if s.err != nil {
		return s.err
	}
	i := len(s.cps) - 1
	buf := s.pending
	s.pending = nil
	chunk := make([]byte, 256<<10)
	for len(s.cps) == i+1 {
		k, err := s.front.Read(chunk)
		buf = append(buf, chunk[:k]...)
		if err == io.EOF {
			if out := s.front.Out(); out != s.size {
				s.err = fmt.Errorf("deflseek: stream decodes to %d bytes, want %d", out, s.size)
				return s.err
			}
			s.front = nil
			break
		}
		if err != nil {
			s.err = fmt.Errorf("deflseek: %w", err)
			return s.err
		}
	}
	if len(s.cps) > i+1 {
		cut := s.cps[i+1].out - s.cps[i].out
		s.pending = bytes.Clone(buf[cut:])
		buf = buf[:cut:cut]
	}
	s.keep(i, buf)
	return nil
}

// decode decodes interval i again from its checkpoint.
func (s *ReaderAt) decode(i int) ([]byte, error) {
	cp := s.cps[i]
	end := s.size
	if i+1 < len(s.cps) {
		end = s.cps[i+1].out
	}
	hist, err := inflateWin(cp.win)
	if err != nil {
		return nil, err
	}
	d := inflate.NewExact(s.r, cp.bit, hist)
	data := make([]byte, end-cp.out)
	if _, err := io.ReadFull(d, data); err != nil {
		return nil, fmt.Errorf("deflseek: decoding from %d: %w", cp.out, err)
	}
	return data, nil
}

func (s *ReaderAt) keep(i int, data []byte) {
	s.byIdx[i] = s.lru.PushFront(&interval{i: i, data: data})
	s.held += int64(len(data))
	for s.held > CacheBytes && s.lru.Len() > 1 {
		el := s.lru.Back()
		iv := el.Value.(*interval)
		s.lru.Remove(el)
		delete(s.byIdx, iv.i)
		s.held -= int64(len(iv.data))
	}
}

func deflateWin(w []byte) []byte {
	var b bytes.Buffer
	fw, _ := flate.NewWriter(&b, flate.BestSpeed)
	fw.Write(w)
	fw.Close()
	return b.Bytes()
}

func inflateWin(c []byte) ([]byte, error) {
	if c == nil {
		return nil, nil
	}
	return io.ReadAll(flate.NewReader(bytes.NewReader(c)))
}

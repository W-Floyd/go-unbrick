package ext4fs

import (
	"io"
	"sync"
)

const (
	chunkSize = 16 << 10
	maxChunks = 1024
)

// reader keeps what is read while a directory is listed. go-ext4 reads the
// inode of every entry, but keeps only the last block of them: in a directory
// whose order is not its inodes', as a mounted filesystem's is by hash, that
// is a read per entry.
type reader struct {
	io.ReaderAt
	size int64

	mu       sync.Mutex
	listings int
	chunks   map[int64][]byte
}

// listing keeps chunks until done is called.
func (r *reader) listing() (done func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listings++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.listings--; r.listings == 0 {
			r.chunks = nil
		}
	}
}

func (r *reader) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	on := r.listings > 0
	r.mu.Unlock()
	if !on || len(p) > chunkSize || off < 0 {
		return r.ReaderAt.ReadAt(p, off)
	}
	n := 0
	for n < len(p) && off < r.size {
		b, err := r.chunk(off / chunkSize)
		if err != nil {
			// What is asked for may be readable where the rest of its chunk is not.
			k, err := r.ReaderAt.ReadAt(p[n:], off)
			return n + k, err
		}
		c := copy(p[n:], b[off%chunkSize:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (r *reader) chunk(i int64) ([]byte, error) {
	r.mu.Lock()
	b := r.chunks[i]
	r.mu.Unlock()
	if b != nil {
		return b, nil
	}
	b = make([]byte, min(chunkSize, r.size-i*chunkSize))
	if n, err := r.ReaderAt.ReadAt(b, i*chunkSize); n < len(b) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.chunks == nil || len(r.chunks) >= maxChunks {
		r.chunks = map[int64][]byte{}
	}
	if r.listings > 0 {
		r.chunks[i] = b
	}
	return b, nil
}

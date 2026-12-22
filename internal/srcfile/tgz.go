package srcfile

import (
	"archive/tar"
	"errors"
	"io"
	"sync"

	gzip "github.com/W-Floyd/go-rapidgzip"

	"github.com/W-Floyd/go-unbrick/internal/infile"
)

// A .tgz is listed in one parallel pass that also builds a seek index, and from
// then on every member is a section of the decompressed stream that the index
// reaches directly. The index is kept for the life of the process, as the
// listing is.
var tgzCache = struct {
	sync.Mutex
	m map[string][]entry
}{m: map[string][]entry{}}

func openTGZ(path string) (*archive, error) {
	tgzCache.Lock()
	defer tgzCache.Unlock()
	es, ok := tgzCache.m[path]
	if !ok {
		f, err := infile.Open(path)
		if err != nil {
			return nil, err
		}
		es, err = indexTGZ(f, f.Size(), true)
		if errors.Is(err, gzip.ErrHeader) {
			// Padding or a signature after the stream, read as another member.
			es, err = indexTGZ(f, f.Size(), false)
		}
		if err != nil {
			f.Close()
			return nil, err
		}
		tgzCache.m[path] = es
	}
	return &archive{entries: es, close: func() error { return nil }}, nil
}

// indexTGZ lists the members of the .tgz in f, which they are read from after.
func indexTGZ(f io.ReaderAt, size int64, multistream bool) ([]entry, error) {
	// Each index point holds a 32 KiB window: spread them on a large package, at
	// the cost of decoding more per random read.
	spacing := int(max(1<<20, size/1024))
	multi := gzip.WithMultistream(multistream)
	z, err := gzip.NewReaderAt(f, size, multi, gzip.WithKeepIndex(true), gzip.WithIndexSpacing(spacing))
	if err != nil {
		return nil, err
	}
	defer gzip.ReleaseBuffers() // after Close: the pools would outlive the only pass that needs them
	defer z.Close()

	var es []entry
	var offs []int64
	tr := tar.NewReader(struct{ io.Reader }{z}) // tar would skip bodies with z's Seek, which needs a finished index
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if isMember(hdr) {
			es = append(es, entry{name: hdr.Name, size: uint64(hdr.Size)})
			offs = append(offs, z.Tell())
		}
	}
	// The index is complete only at the end of the stream, past the tar's.
	if _, err := io.Copy(io.Discard, z); err != nil {
		return nil, err
	}
	ix, err := z.Index()
	if err != nil {
		return nil, err
	}
	// Not z itself: a Reader caches decoded chunks only for an index it was given.
	ra, err := gzip.NewReaderAt(f, size, multi, gzip.WithIndex(ix))
	if err != nil {
		return nil, err
	}
	for i := range es {
		sr := io.NewSectionReader(ra, offs[i], int64(es[i].size))
		es[i].at = sr
		es[i].open = func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(sr, 0, sr.Size())), nil }
	}
	return es, nil
}

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"

	rf "github.com/W-Floyd/go-rankflate"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"

	"github.com/W-Floyd/go-unbrick/internal/carve"
)

// rankflateFrom is the smallest stream rebuilt from its content, not kept: fitting the
// encoder costs 50-340 ms a stream. RANKFLATE_FROM sets it, 0 for never.
var rankflateFrom = func() int64 {
	if n, err := strconv.ParseInt(os.Getenv("RANKFLATE_FROM"), 10, 64); err == nil {
		return n
	}
	return 64 << 20
}()

var (
	rankflateID = reassemble.OpID{Name: "unbrick.dev/rankflate", Version: 1}
	gzipID      = reassemble.OpID{Name: "unbrick.dev/gzip", Version: 1}
)

// rankflateAnalyzer is the pure-Go part of go-reassemble's deflate analyzer, whose package
// links preflate. A stream it fails is left to inflateView.
type rankflateAnalyzer struct{}

func (rankflateAnalyzer) ID() reassemble.OpID { return rankflateID }
func (rankflateAnalyzer) Sniff(_ []byte, size int64, h reassemble.Hint) bool {
	return h.Kind == "deflate" && rankflateFrom > 0 && size >= rankflateFrom
}

func (rankflateAnalyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	size := obj.Size()
	pr, pw := io.Pipe()
	var side bytes.Buffer
	var res *rf.Result
	done := make(chan error, 1)
	go func() {
		var err error
		res, err = rf.AnalyzeStream(ctx, obj, size, &capped{pw, rankflate.MaxPlain(size)}, &side,
			&rf.Options{ChunkSize: 1 << 20, Verify: true, VerifySample: 1, MaxSide: 0.25, MaxChunk: 256 << 20})
		pw.CloseWithError(err)
		done <- err
	}()
	plain, err := emit.Child(pr, reassemble.Hint{Path: obj.Hint().Path})
	pr.CloseWithError(errors.New("no longer read"))
	if err := errors.Join(<-done, err); err != nil {
		return nil, err
	}
	if res.Index.End != size {
		return nil, fmt.Errorf("the stream ends at %d of %d bytes", res.Index.End, size)
	}
	if end := obj.Hint().End; end != nil {
		end(size)
	}
	in := []reassemble.InputSpec{plain, {}, {}}
	for i, b := range [][]byte{side.Bytes(), res.Index.Encode()} {
		if len(b) <= reassemble.MaxInline {
			in[i+1], err = emit.Data(b)
		} else {
			in[i+1], err = emit.Raw(bytes.NewReader(b))
		}
		if err != nil {
			return nil, err
		}
	}
	return &reassemble.Proposal{Op: rankflate.ID, Params: struct{}{}, Inputs: in, Verified: true}, nil
}

// capped fails a write past n bytes, against deflate bombs.
type capped struct {
	w io.Writer
	n int64
}

func (c *capped) Write(p []byte) (int, error) {
	if c.n -= int64(len(p)); c.n < 0 {
		return 0, errors.New("too much plain text")
	}
	return c.w.Write(p)
}

// gzipAnalyzer takes a gzip file of one member whose stream rankflate rebuilds. Any other
// is left to carveAnalyzer, which stores its content beside it.
type gzipAnalyzer struct{}

func (gzipAnalyzer) ID() reassemble.OpID { return gzipID }
func (gzipAnalyzer) Sniff(head []byte, size int64, h reassemble.Hint) bool {
	if h.Kind != "" || rankflateFrom <= 0 || size < rankflateFrom {
		return false
	}
	e, ok := carve.Format(carve.FromReaderAt(path.Base(h.Path), bytes.NewReader(head), size))
	return ok && e.Kind == "gzip"
}

func (gzipAnalyzer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	_, kids, err := carve.FromReaderAt(path.Base(obj.Hint().Path), obj, obj.Size()).Children()
	if err != nil {
		return nil, err
	}
	if len(kids) != 1 {
		return nil, fmt.Errorf("%d members", len(kids))
	}
	// gzip.NewReader reads the header alone from a reader that is an io.ByteReader.
	at := &counter{r: bufio.NewReader(io.NewSectionReader(obj, 0, obj.Size()))}
	if _, err := gzip.NewReader(at); err != nil {
		return nil, err
	}
	n := obj.Size() - at.n - 8
	if n <= 0 {
		return nil, errors.New("too short")
	}
	head, tail := make([]byte, at.n), make([]byte, 8)
	if _, err := obj.ReadAt(head, 0); err != nil {
		return nil, err
	}
	if _, err := obj.ReadAt(tail, at.n+n); err != nil && err != io.EOF {
		return nil, err
	}
	// Told the end only by a stream rebuilt to n bytes: a second member or trailing data
	// would otherwise pass as this one's.
	var end int64
	in, err := emit.Child(io.NewSectionReader(obj, at.n, n),
		reassemble.Hint{Path: kids[0].Name, Kind: "deflate", Synthetic: true, End: func(e int64) { end = e }})
	if err != nil {
		return nil, err
	}
	if end != n {
		return nil, errors.New("not one member rankflate rebuilds")
	}
	var b splice.Builder
	b.Literal(head)
	b.Entry(b.Input(in, 0, n), reassemble.Entry{Path: kids[0].Name, Kind: "deflate"})
	b.Literal(tail)
	return b.Finish(emit)
}

type counter struct {
	r *bufio.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *counter) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

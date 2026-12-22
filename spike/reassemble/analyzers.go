package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"path"
	"slices"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"

	"github.com/W-Floyd/go-unbrick/internal/carve"
)

// registry is pure Go: builtin.Registry pulls in preflate, HDiffPatch and zlib through cgo.
func registry() *reassemble.Registry {
	r := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{splice.Op{}, inflate.Op{}, rankflate.Op{}} {
		if err := r.RegisterOp(op); err != nil {
			panic(err)
		}
	}
	for i, a := range []reassemble.Analyzer{carveAnalyzer{}, inflateView{}, rankflateAnalyzer{}, gzipAnalyzer{}, withEmpty{tar.Analyzer{}, tarID}, withEmpty{zip.Analyzer{}, zipID}} {
		if err := r.RegisterAnalyzer(a, 100*(i+1)); err != nil {
			panic(err)
		}
	}
	return r
}

var inflateID = reassemble.OpID{Name: "unbrick.dev/inflate", Version: 1}

// inflateView gives a deflate stream's content as a view, decoded again when read. The
// built-in analyzer proves it can re-deflate instead, which a reader never needs.
type inflateView struct{}

func (inflateView) ID() reassemble.OpID { return inflateID }
func (inflateView) Sniff(_ []byte, size int64, h reassemble.Hint) bool {
	return h.Kind == "deflate" && size > 0
}
func (inflateView) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	_, err := emit.View(nil, reassemble.Hint{Path: obj.Hint().Path}, inflate.ID, inflate.Params{Length: obj.Size()})
	return nil, err
}

var (
	zipID = reassemble.OpID{Name: "unbrick.dev/zip", Version: 1}
	tarID = reassemble.OpID{Name: "unbrick.dev/tar", Version: 1}
)

// withEmpty adds an archive's empty members, which a recipe has no use for and the built-in
// analyzers leave out, as views.
type withEmpty struct {
	streamAnalyzer
	id reassemble.OpID
}

type streamAnalyzer interface {
	reassemble.Analyzer
	reassemble.Streamer
}

func (w withEmpty) ID() reassemble.OpID { return w.id }

func (w withEmpty) Views(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) error {
	_, kids, err := carve.FromReaderAt(path.Base(obj.Hint().Path), obj, obj.Size()).Children()
	if err != nil {
		return err
	}
	for _, k := range kids {
		if k.Size == 0 {
			if _, err := emit.View(bytes.NewReader(nil), reassemble.Hint{Path: k.Name}, reassemble.OpID{}, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

var carveID = reassemble.OpID{Name: "unbrick.dev/carve", Version: 1}

// presentation kinds render text from bytes. They stay live: a stored rendering would
// outlast the parser version that made it.
var presentation = map[string]bool{"dex": true, "binary xml": true, "resource table": true}

// carveAnalyzer makes every carve Expander an analyzer. A member whose bytes lie in its
// container becomes an input of a splice@1; any other (decompressed, joined) a stored view.
type carveAnalyzer struct{}

func (carveAnalyzer) ID() reassemble.OpID { return carveID }

func (carveAnalyzer) Sniff(head []byte, size int64, h reassemble.Hint) bool {
	if h.Kind != "" || size == 0 {
		return false
	}
	e, ok := carve.Format(carve.FromReaderAt(path.Base(h.Path), bytes.NewReader(head), size))
	return ok && !presentation[e.Kind]
}

type placed struct {
	kid  *carve.Node
	segs []reassemble.Piece // where its bytes lie in the container; nil if they do not
}

func (carveAnalyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	tr := &tracer{r: obj}
	_, kids, err := carve.FromReaderAt(path.Base(obj.Hint().Path), tr, obj.Size()).Children()
	if err != nil {
		return nil, err
	}
	if len(kids) == 0 {
		return nil, errors.New("no members")
	}
	var whole []byte // for expanders that parse from a copy, whose reads show nothing
	if obj.Size() <= 256<<20 {
		whole = make([]byte, obj.Size())
		if _, err := obj.ReadAt(whole, 0); err != nil && err != io.EOF {
			return nil, err
		}
	}
	type run struct {
		at, kidOff, n int64
		kid           int
	}
	var ps []placed
	var runs []run
	var covered int64
	for i, k := range kids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		segs, err := locate(k, tr, whole)
		if err != nil {
			return nil, err
		}
		ps = append(ps, placed{k, segs})
		var off int64
		for _, s := range segs {
			runs = append(runs, run{s.Off, off, s.Len, i})
			off += s.Len
			covered += s.Len
		}
	}
	slices.SortFunc(runs, func(a, b run) int { return cmp.Compare(a.at, b.at) })
	for i := 1; i < len(runs); i++ {
		if runs[i].at < runs[i-1].at+runs[i-1].n { // shared bytes: one of them has to be a view
			covered -= size(ps[runs[i].kid].segs)
			ps[runs[i].kid].segs = nil
		}
	}
	inPlace := covered >= obj.Size()/2 // else the splice would be mostly residue

	inputs := make([]reassemble.InputSpec, len(ps))
	for i, p := range ps {
		h := reassemble.Hint{Path: p.kid.Name}
		if inPlace && p.segs != nil {
			pc := reassemble.NewPieces(obj, p.segs)
			if inputs[i], err = emit.Child(io.NewSectionReader(pc, 0, pc.Size()), h); err != nil {
				return nil, err
			}
			continue
		}
		rc, err := p.kid.Reader()
		if err != nil {
			return nil, err
		}
		_, err = emit.View(&stickyEOF{r: rc}, h, reassemble.OpID{}, nil)
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	if !inPlace {
		return nil, nil
	}
	var b splice.Builder
	var pos int64
	literal := func(to int64) error {
		p := make([]byte, to-pos)
		if _, err := obj.ReadAt(p, pos); err != nil && err != io.EOF {
			return err
		}
		b.Literal(p)
		return nil
	}
	named := map[int]bool{}
	for _, r := range runs {
		if ps[r.kid].segs == nil {
			continue
		}
		if err := literal(r.at); err != nil {
			return nil, err
		}
		in := b.Input(inputs[r.kid], r.kidOff, r.n)
		if !named[r.kid] {
			named[r.kid] = true
			b.Entry(in, reassemble.Entry{Path: ps[r.kid].kid.Name})
		}
		pos = r.at + r.n
	}
	if err := literal(obj.Size()); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// stickyEOF keeps saying EOF: carve's host decompressors fail a read after theirs.
type stickyEOF struct {
	r    io.Reader
	done bool
}

func (s *stickyEOF) Read(p []byte) (int, error) {
	if s.done {
		return 0, io.EOF
	}
	n, err := s.r.Read(p)
	s.done = err == io.EOF
	return n, err
}

func size(ps []reassemble.Piece) (n int64) {
	for _, p := range ps {
		n += p.Len
	}
	return n
}

// locate finds where k's bytes lie in its container: by the container reads that reading k
// makes, or by searching whole. nil if they do not lie there.
func locate(k *carve.Node, tr *tracer, whole []byte) ([]reassemble.Piece, error) {
	if !k.RandomAccess() || k.Size <= 0 {
		return nil, nil
	}
	rc, err := k.Reader()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var out []reassemble.Piece
	buf, want := make([]byte, 1<<20), make([]byte, 1<<20)
	for done := int64(0); done < k.Size; {
		tr.take()
		n, err := io.ReadFull(rc, buf[:min(int64(len(buf)), k.Size-done)])
		if err != nil {
			return nil, err
		}
		reads := tr.take()
		if done == 0 && len(reads) == 0 {
			b, err := k.Bytes()
			if err != nil {
				return nil, err
			}
			if at := bytes.Index(whole, b); at >= 0 {
				return []reassemble.Piece{{Off: int64(at), Len: int64(len(b))}}, nil
			}
			return nil, nil
		}
		if size(reads) != int64(n) {
			return nil, nil
		}
		at := 0
		for _, p := range reads {
			w := want[:p.Len]
			if _, err := tr.r.ReadAt(w, p.Off); err != nil && err != io.EOF {
				return nil, err
			}
			if !bytes.Equal(w, buf[at:at+int(p.Len)]) {
				return nil, nil
			}
			at += int(p.Len)
			if l := len(out) - 1; l >= 0 && out[l].Off+out[l].Len == p.Off {
				out[l].Len += p.Len
			} else {
				out = append(out, p)
			}
		}
		done += int64(n)
	}
	return out, nil
}

// tracer notes the ranges read through it.
type tracer struct {
	r     io.ReaderAt
	mu    sync.Mutex
	reads []reassemble.Piece
}

func (t *tracer) ReadAt(p []byte, off int64) (int, error) {
	n, err := t.r.ReadAt(p, off)
	if n > 0 {
		t.mu.Lock()
		t.reads = append(t.reads, reassemble.Piece{Off: off, Len: int64(n)})
		t.mu.Unlock()
	}
	return n, err
}

func (t *tracer) take() []reassemble.Piece {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.reads
	t.reads = nil
	return r
}

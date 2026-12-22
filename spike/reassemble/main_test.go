package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/W-Floyd/go-unbrick/internal/carve"
)

type file struct {
	name string
	data []byte
}

func zipOf(method uint16, fs ...file) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range fs {
		h := &zip.FileHeader{Name: f.name, Method: method}
		m, _ := w.CreateHeader(h)
		m.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

func tarOf(fs ...file) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range fs {
		w.WriteHeader(&tar.Header{Name: f.name, Size: int64(len(f.data)), Mode: 0o644})
		w.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

func gz(p []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(p)
	w.Close()
	return b.Bytes()
}

// sparse is an Android sparse image of blocks 4 KiB blocks, data at block at.
func sparse(blocks, at int, data []byte) []byte {
	le := binary.LittleEndian
	n := len(data) / 4096
	b := le.AppendUint32(nil, 0xed26ff3a)
	for _, v := range []uint16{1, 0, 28, 12} {
		b = le.AppendUint16(b, v)
	}
	for _, v := range []int{4096, blocks, 3, 0} {
		b = le.AppendUint32(b, uint32(v))
	}
	chunk := func(kind uint16, blocks int, body []byte) {
		b = le.AppendUint16(b, kind)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint32(b, uint32(blocks))
		b = append(le.AppendUint32(b, uint32(12+len(body))), body...)
	}
	chunk(0xcac3, at, nil)
	chunk(0xcac1, n, data)
	chunk(0xcac3, blocks-at-n, nil)
	return b
}

func TestStoredTreeIsLive(t *testing.T) {
	var text []byte
	for i := range 4000 {
		text = fmt.Appendf(text, "line %d\n", i)
	}
	text = text[:len(text)/4096*4096]
	fs := []file{{"a/text", text}, {"a/empty", nil}, {"b", []byte("b")}, {"same", text}}
	for _, tt := range []struct {
		name string
		data []byte
		gap  string // why the store is known to differ
	}{
		{"deflated.zip", zipOf(zip.Deflate, fs...), ""},
		{"stored.zip", zipOf(zip.Store, fs...), ""},
		{"files.tar", tarOf(fs...), ""},
		{"nested.zip", zipOf(zip.Deflate, file{"x.tar.gz", gz(tarOf(fs...))}, file{"i.zip", zipOf(zip.Store, fs...)}), ""},
		{"text.gz", gz(text), ""},
		{"members.gz", append(gz(text), gz(text)...), ""},
		{"trailing.gz", append(gz(text), make([]byte, 512)...), ""},
		{"sparse.img", sparse(64, 8, text), ""},
		{"sparse.zip", zipOf(zip.Deflate, file{"system.img", sparse(64, 8, text)}), ""},
		{"chunks.zip", zipOf(zip.Deflate, file{"super.img_sparsechunk.0", sparse(64, 0, text)}, file{"super.img_sparsechunk.1", sparse(64, 32, text)}),
			"the zip analyzer lists the chunks; carve joins them into super.img"},
	} {
		for _, from := range []int64{0, 1} { // decoding streams only, or rebuilding them too
			t.Run(fmt.Sprintf("%s/rankflate from %d", tt.name, from), func(t *testing.T) {
				defer func(n int64) { rankflateFrom = n }(rankflateFrom)
				rankflateFrom = from
				p := filepath.Join(t.TempDir(), tt.name)
				if err := os.WriteFile(p, tt.data, 0o644); err != nil {
					t.Fatal(err)
				}
				n, err := carve.Open(p)
				if err != nil {
					t.Fatal(err)
				}
				want := leaves(n, nil)
				c, err := openCache(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				h, err := c.Add(context.Background(), p)
				if err != nil {
					t.Fatal(err)
				}
				var built bytes.Buffer
				if err := c.a.Build(context.Background(), h, &built); err != nil || !bytes.Equal(built.Bytes(), tt.data) {
					t.Errorf("not rebuilt: %v", err)
				}
				carve.Prepend(c.Expander())
				for _, ids := range []bool{false, true} {
					root, err := c.Root(p)
					if err != nil {
						t.Fatal(err)
					}
					got := leaves(root, nil)
					if ids {
						got = leaves(root, c.Hash)
					}
					if slices.Equal(got, want) != (tt.gap == "") {
						t.Errorf("ids %v: got %q\nwant %q\nknown gap: %q", ids, got, want, tt.gap)
					}
				}
			})
		}
	}
}

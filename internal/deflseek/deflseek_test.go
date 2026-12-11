package deflseek

import (
	"bytes"
	"compress/flate"
	"io"
	"math/rand"
	"sync"
	"testing"
)

func sample(n int) []byte {
	rng := rand.New(rand.NewSource(1))
	words := []string{"ext4 ", "inode ", "extent ", "\x00\x00\x00\x00\x00\x00\x00\x00", "superblock "}
	var b bytes.Buffer
	for b.Len() < n {
		switch rng.Intn(5000) {
		case 0:
			r := make([]byte, 40<<10)
			rng.Read(r)
			b.Write(r)
		case 1:
			b.Write(make([]byte, 1<<20)) // sparse run: one block yields a lot
		default:
			b.WriteString(words[rng.Intn(len(words))])
		}
	}
	return b.Bytes()[:n]
}

func TestReadAt(t *testing.T) {
	defer func(e, c int64) { Every, CacheBytes = e, c }(Every, CacheBytes)
	Every, CacheBytes = 256<<10, 1<<20
	data := sample(8 << 20)
	for _, tc := range []struct {
		name  string
		level int
	}{
		{"stored", flate.NoCompression},
		{"huffman", flate.HuffmanOnly},
		{"fast", flate.BestSpeed},
		{"default", flate.DefaultCompression},
		{"best", flate.BestCompression},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var comp bytes.Buffer
			w, _ := flate.NewWriter(&comp, tc.level)
			w.Write(data)
			w.Close()
			// Padding either side: the stream is a range of its container.
			pre := []byte("local header")
			src := append(append(bytes.Clone(pre), comp.Bytes()...), "trailer"...)
			s := New(bytes.NewReader(src), int64(len(pre)), int64(len(pre)+comp.Len()), int64(len(data)))

			check := func(off, n int64) {
				t.Helper()
				p := make([]byte, n)
				k, err := s.ReadAt(p, off)
				want := data[min(off, int64(len(data))):min(off+n, int64(len(data)))]
				if k != len(want) || !bytes.Equal(p[:k], want) {
					t.Fatalf("ReadAt(%d, %d): %d bytes, differ=%v, err %v", n, off, k, !bytes.Equal(p[:k], want), err)
				}
				if (k < int(n)) != (err == io.EOF) {
					t.Fatalf("ReadAt(%d, %d): %d bytes, err %v", n, off, k, err)
				}
			}
			// A far read first, then back to the start: resumes from checkpoints, not the pass.
			check(int64(len(data))-100, 100)
			check(0, 4096)
			check(int64(len(data))-10, 100) // short at the end
			rng := rand.New(rand.NewSource(2))
			for range 200 {
				check(rng.Int63n(int64(len(data))), rng.Int63n(600<<10))
			}
			if len(s.cps) < 3 {
				t.Fatalf("%d checkpoints for %d bytes at %d apart", len(s.cps), len(data), Every)
			}
			var wg sync.WaitGroup
			for g := range 4 {
				wg.Go(func() {
					rng := rand.New(rand.NewSource(int64(g)))
					for range 50 {
						off, n := rng.Int63n(int64(len(data))), rng.Int63n(64<<10)
						p := make([]byte, n)
						k, _ := s.ReadAt(p, off)
						if !bytes.Equal(p[:k], data[off:off+int64(k)]) {
							t.Errorf("concurrent ReadAt(%d, %d) differs", n, off)
						}
					}
				})
			}
			wg.Wait()
			got, err := io.ReadAll(io.NewSectionReader(s, 0, s.Size()))
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("sequential read: %d bytes, err %v", len(got), err)
			}
		})
	}
}

func TestWrongSize(t *testing.T) {
	var comp bytes.Buffer
	w, _ := flate.NewWriter(&comp, 6)
	w.Write(sample(1 << 20))
	w.Close()
	s := New(bytes.NewReader(comp.Bytes()), 0, int64(comp.Len()), 2<<20)
	if _, err := s.ReadAt(make([]byte, 10), (2<<20)-10); err == nil || err == io.EOF {
		t.Fatalf("reading past a short stream: err %v", err)
	}
}

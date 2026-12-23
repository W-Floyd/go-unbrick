package analysis

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/W-Floyd/go-unbrick/internal/carve"
)

func gzAt(t *testing.T, level int, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := gzip.NewWriterLevel(&out, level)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// unreadable counts the reads it refuses.
type unreadable struct{ n *atomic.Int32 }

func (u unreadable) ReadAt([]byte, int64) (int, error) {
	u.n.Add(1)
	return 0, errors.New("read")
}

// opening has the inputs' files opened by open for the test.
func opening(t *testing.T, open func(name string, b []byte) *carve.Node) {
	old := OpenRoot
	t.Cleanup(func() { OpenRoot = old })
	OpenRoot = func(p string) (*carve.Node, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return open(p[strings.LastIndexByte(p, '/')+1:], b), nil
	}
}

func contentID(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func withIDs(name string, b []byte) *carve.Node {
	return carve.FromContent(name, bytes.NewReader(b), int64(len(b)), contentID(b))
}

// lines are a run's entries as "kind name: summary", with those inside them indented.
func entryLines(r *Run) []string {
	var out []string
	var walk func(l *Level, indent string)
	walk = func(l *Level, indent string) {
		for _, e := range r.Entries(l, false) {
			s := indent + string(rune(e.Kind)) + " " + strings.TrimSuffix(e.Name, "/")
			if e.Summary != "" {
				s += ": " + e.Summary
			}
			out = append(out, s)
			if e.HasKids {
				if in, err := r.Open(l, e); err == nil {
					walk(in, indent+"  ")
				}
			}
		}
	}
	walk(r.Root(), "")
	return out
}

// Files from a content store are told apart, or not, by their ids alone.
func TestContentIDsAreNotRead(t *testing.T) {
	a := writeFiles(t, map[string][]byte{"same.bin": []byte("same"), "diff.bin": []byte("old!"), "was.bin": []byte("moved"), "decoy": []byte("12345")})
	b := writeFiles(t, map[string][]byte{"same.bin": []byte("same"), "diff.bin": []byte("new!"), "is.bin": []byte("moved"), "decoy": []byte("12345")})
	want := []string{"~ diff.bin", "> was.bin -> is.bin"}
	for _, trust := range []bool{true, false} {
		for depth, reads := range map[int]int32{1: 0, 3: 2} { // deeper, only whether diff.bin is a container
			var n atomic.Int32
			opening(t, func(name string, b []byte) *carve.Node {
				return carve.FromContent(name, unreadable{&n}, int64(len(b)), contentID(b))
			})
			r := Start(Config{A: a, B: b, Depth: depth, Verify: !trust})
			<-r.Done()
			got := entryLines(r)
			slices.Sort(got)
			slices.Sort(want)
			if r.Err() != nil || !slices.Equal(got, want) || n.Load() > reads {
				t.Errorf("trust %v, depth %d: %v, %q, %d reads; want %q, at most %d", trust, depth, r.Err(), got, n.Load(), want, reads)
			}
		}
	}
}

func TestSameContentsPackedDifferently(t *testing.T) {
	t1, t2 := time.Unix(1_700_000_000, 0), time.Unix(1_800_000_000, 0)
	var text []byte
	for i := range 2000 {
		text = fmt.Appendf(text, "line %d of %d\n", i*i, i%7)
	}
	gz1, gz9 := gzAt(t, 1, text), gzAt(t, 9, text)
	// gzip's header says how it was compressed: the same size, but other bytes.
	gzOS := slices.Clone(gz9)
	gzOS[9] ^= 1
	if len(gz1) == len(gz9) {
		t.Fatal("setup: the levels give one size")
	}
	noIDs := func(name string, b []byte) *carve.Node { return carve.FromBytes(name, b) }
	for _, c := range []struct {
		name    string
		open    func(string, []byte) *carve.Node
		file    string
		a, b    []byte
		want    []string
		summary string
	}{
		{"a gzip at two levels", withIDs, "x.gz", gz1, gz9, []string{"≡ x.gz: packed differently"}, "0 changed, 0 added, 0 removed, 0 renamed, 0 unchanged, 1 metadata-only"},
		{"... whose sizes tell", noIDs, "x.gz", gz1, gz9, []string{"≡ x.gz: packed differently"}, ""},
		{"a gzip of one size", withIDs, "x.gz", gz9, gzOS, []string{"≡ x.gz: packed differently"}, ""},
		{"... which nothing tells", noIDs, "x.gz", gz9, gzOS, nil, "0 changed, 0 added, 0 removed, 0 renamed, 1 unchanged"},
		{"the same gzip", withIDs, "x.gz", gz9, gz9, nil, "0 changed, 0 added, 0 removed, 0 renamed, 1 unchanged"},
		{"a tar of other times", withIDs, "x.tar", tarAt(t, t1, "m", "same", "n", "too"), tarAt(t, t2, "m", "same", "n", "too"),
			[]string{"≡ x.tar: mtime of 2 of 2 members"}, ""},
		{"a repacked member", withIDs, "x.tar", tarOf(t, "in.gz", gz1, "m", "same"), tarOf(t, "in.gz", gz9, "m", "same"),
			[]string{"≡ x.tar: 1 member packed differently", "  ≡ in.gz: packed differently"},
			"0 changed, 0 added, 0 removed, 0 renamed, 1 unchanged, 2 metadata-only"},
		{"a repacked member and a changed one", withIDs, "x.tar", tarOf(t, "in.gz", gz1, "m", "old!"), tarOf(t, "in.gz", gz9, "m", "new!"),
			[]string{"~ x.tar: 1 changed, 1 metadata-only", "  ≡ in.gz: packed differently", "  ~ m"}, ""},
	} {
		a, b := writeFiles(t, map[string][]byte{c.file: c.a}), writeFiles(t, map[string][]byte{c.file: c.b})
		opening(t, c.open)
		check := func(how string, r *Run) {
			got := entryLines(r)
			if r.Err() != nil || !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: %v, %q\nwant %q", c.name, how, r.Err(), got, c.want)
			}
			if s := r.Summary(); c.summary != "" && s != c.summary {
				t.Errorf("%s, %s: %q, want %q", c.name, how, s, c.summary)
			}
		}
		r := Start(Config{A: a, B: b, Depth: 3})
		<-r.Done()
		check("at once", r)
		if c.want == nil {
			continue
		}
		// Stopping short of the members, and then going on, ends the same.
		r = Start(Config{A: a, B: b, Depth: 1})
		<-r.Done()
		for range 3 {
			if n, err := r.Deepen(); err != nil || n == 0 {
				break
			}
			waitFor(t, "going deeper", func() bool { return !r.Working() })
		}
		c.summary = "" // members compared later are counted beside their container
		check("deepened", r)
		if s := r.Summary(); strings.HasPrefix(c.want[0], "≡") != strings.HasPrefix(s, "0 changed") {
			t.Errorf("%s, deepened: %q", c.name, s)
		}
	}
}

// A member that cannot be read is not said to be the same when the containers differ.
func TestUnreadableMemberIsNotSame(t *testing.T) {
	broken := func(b []byte) []byte { return b[:len(b)-600] }
	noise := []byte(strings.Repeat("x", 3000))
	a := writeFiles(t, map[string][]byte{"p.tar": tarOf(t, "m", noise)})
	b := writeFiles(t, map[string][]byte{"p.tar": tarOf(t, "m", noise)})
	opening(t, func(name string, b []byte) *carve.Node {
		at := io.NewSectionReader(bytes.NewReader(broken(b)), 0, int64(len(b)))
		return carve.FromContent(name, at, int64(len(b)), contentID([]byte(name+t.TempDir())))
	})
	r := Start(Config{A: a, B: b, Depth: 3})
	<-r.Done()
	if got := entryLines(r); len(got) == 0 || !strings.HasPrefix(got[0], "~ p.tar") {
		t.Errorf("%q, %q", got, r.Summary())
	}
}

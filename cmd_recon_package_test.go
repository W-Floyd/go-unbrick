package main

import (
	"archive/tar"
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	ifacts "github.com/W-Floyd/go-unbrick/internal/facts"
	"github.com/W-Floyd/go-unbrick/internal/headunit/headunittest"
	"github.com/W-Floyd/go-unbrick/pkg/carve"
	"github.com/W-Floyd/go-unbrick/pkg/facts"
)

// What recon says of a package, and what pkg/facts says through pkg/carve.Package,
// are the same.
func TestPackageFactsAsLibrary(t *testing.T) {
	key, iv := bytes.Repeat([]byte{7}, 32), iv16(3)
	files := headunittest.Files()
	for _, im := range headunittest.Images() {
		pad := 16 - len(im.Data)%16
		plain := append(slices.Clone(im.Data), bytes.Repeat([]byte{byte(pad)}, pad)...)
		files[im.Enc] = encrypted(t, plain, key, iv, map[string][]byte{"test_key": key, "test_iv": iv})
	}
	path := filepath.Join(t.TempDir(), "pkg.tar")
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(files[name])), Mode: 0o644})
		tw.Write(files[name])
	}
	tw.Close()
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	want := slices.DeleteFunc(slices.Clone(headunittest.Lines), func(l string) bool {
		return l == "Modem firmware: ARM, testQ (vzw)" // no UBI image is built
	})
	bag := ifacts.NewBag()
	learnPackageFacts(path, bag)
	if got := identityFactLines(bag); !slices.Equal(got, want) {
		t.Errorf("recon: got %q\nwant %q", got, want)
	}
	root, err := carveRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := facts.Learn(context.Background(), carve.Package(root))
	if err != nil || !slices.Equal(rep.Lines, want) {
		t.Errorf("pkg/facts: %v, got %+v\nwant %q", err, rep, want)
	}
}

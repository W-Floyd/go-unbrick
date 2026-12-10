package infile

import (
	"os"
	"path/filepath"
	"testing"
)

// Reads of a watched path are counted, through any File opened for it while watched; not before, not after stop.
func TestCountReads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, make([]byte, 1000), 0o644)
	before, _ := Open(p)
	defer before.Close()
	read, stop := CountReads(p)
	f, err := Open(filepath.Join(filepath.Dir(p), ".", "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.ReadAt(make([]byte, 100), 0)
	f.ReadAt(make([]byte, 10), 990) // 10 of them there
	before.ReadAt(make([]byte, 100), 0)
	stop()
	after, _ := Open(p)
	defer after.Close()
	after.ReadAt(make([]byte, 100), 0)
	if got := read(); got != 110 {
		t.Errorf("counted %d, want 110", got)
	}
}

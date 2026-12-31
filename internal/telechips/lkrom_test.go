package telechips

import (
	"encoding/binary"
	"os"
	"testing"
)

// lkromImage builds a synthetic "ANDROID@TCSBLBS_" image: a header, a table
// of 9 (offset,size) pairs tiling [0x200, end) with no gaps, matching the
// shape a real image has (see lkrom.go's doc comment) but with placeholder
// content -- just enough for each entry's own first bytes to be read.
func lkromImage(t *testing.T) []byte {
	t.Helper()
	// Nine ranges (matching lkromEntryCount), in file order, sized
	// arbitrarily but contiguous from 0x200.
	bounds := []uint64{0x200, 0x400, 0x1000, 0x1100, 0x2100, 0x2200, 0x2300, 0x2400, 0x3000, 0x3100}
	if len(bounds) != lkromEntryCount+1 {
		t.Fatalf("test bug: %d ranges for %d table entries", len(bounds)-1, lkromEntryCount)
	}
	img := make([]byte, bounds[len(bounds)-1])
	copy(img, "ANDROID@TCSBLBS_")
	copy(img[0x18:], "V7  TEST")
	// Table order deliberately NOT the same as file order, mirroring the real
	// image: slot 0 names the LAST range, the last slot names the FIRST.
	order := []int{8, 7, 6, 5, 4, 3, 2, 1, 0}
	le := binary.LittleEndian
	for slot, rangeIdx := range order {
		off := lkromTableOff + slot*lkromEntrySize
		start := bounds[rangeIdx]
		size := bounds[rangeIdx+1] - start
		le.PutUint64(img[off:], start)
		le.PutUint64(img[off+8:], size)
	}
	copy(img[0x400:], "BL1C@TESTTAG")
	copy(img[0x2200:], "Ver:LB__")
	return img
}

func TestParseLKROM(t *testing.T) {
	img := lkromImage(t)
	if !IsLKROM(img) || IsLKROM(img[:4]) || IsLKROM([]byte("ANDROID@")) {
		t.Fatal("IsLKROM")
	}
	other := append([]byte(nil), img...)
	copy(other, "ANDROID@KERN\x00\x00\x00\x00") // tcsb-boot.img's header
	if IsLKROM(other) {
		t.Error(`IsLKROM accepted an "ANDROID@" image without TCSBLBS_`)
	}
	lk, err := ParseLKROM(img)
	if err != nil {
		t.Fatal(err)
	}
	if lk.VersionTag != "V7  TEST" {
		t.Errorf("version tag: %q", lk.VersionTag)
	}
	if len(lk.Entries) != lkromEntryCount {
		t.Fatalf("entries: got %d, want %d", len(lk.Entries), lkromEntryCount)
	}
	if !lk.Contiguous() {
		t.Error("synthetic image should tile contiguously")
	}
	sorted := lk.Sorted()
	if sorted[0].Offset != 0x200 || sorted[len(sorted)-1].Offset+sorted[len(sorted)-1].Size != uint64(len(img)) {
		t.Errorf("sorted range: first=%+v last=%+v", sorted[0], sorted[len(sorted)-1])
	}
	// The BL1-tagged range is [0x400,0x1000) -- find it and check the tag
	// survived.
	var sawBL1, sawTrailer bool
	for _, e := range sorted {
		switch {
		case e.Offset == 0x400:
			sawBL1 = true
			if e.Tag != "BL1C@TESTTAG" {
				t.Errorf("BL1 tag: %q", e.Tag)
			}
		case e.Offset == 0x2200:
			sawTrailer = true
			if e.Tag != "Ver:LB__" {
				t.Errorf("trailer tag: %q", e.Tag)
			}
		}
	}
	if !sawBL1 || !sawTrailer {
		t.Errorf("expected ranges not found: BL1=%v trailer=%v", sawBL1, sawTrailer)
	}
}

// A full-base image carries the same table but with its 16 magic bytes
// replaced by a ciphertext block. IsLKROM must recognize it from the table
// structure, and ParseLKROM must read it exactly as the clear-magic form --
// while a non-"ANDROID@" header whose table does NOT tile is still rejected,
// so the structural check doesn't become a catch-all.
func TestLKROMEncryptedMagic(t *testing.T) {
	enc := lkromImage(t)
	// Arbitrary 16-byte ciphertext magic -- not an "ANDROID@..." prefix.
	copy(enc[:16], []byte{0xa9, 0x47, 0xad, 0x30, 0x16, 0x2d, 0xe0, 0x04, 0xde, 0xcf, 0xa5, 0x8d, 0xe9, 0xd3, 0xe0, 0xab})
	if !IsLKROM(enc) {
		t.Fatal("IsLKROM rejected an encrypted-magic image whose table tiles")
	}
	if !IsLKROM(enc[:0xb0]) {
		t.Error("IsLKROM should match an encrypted-magic head buffer (table-only, pre-EOF)")
	}
	lk, err := ParseLKROM(enc)
	if err != nil {
		t.Fatal(err)
	}
	if lk.VersionTag != "V7  TEST" || !lk.Contiguous() || len(lk.Entries) != lkromEntryCount {
		t.Errorf("parsed encrypted-magic image wrong: tag=%q contiguous=%v entries=%d", lk.VersionTag, lk.Contiguous(), len(lk.Entries))
	}

	// Adversarial: a non-magic header must NOT be accepted unless its table
	// genuinely tiles from 0x200 to EOF.
	bad := lkromImage(t)
	copy(bad[:16], []byte{0xa9, 0x47, 0xad, 0x30, 0x16, 0x2d, 0xe0, 0x04, 0xde, 0xcf, 0xa5, 0x8d, 0xe9, 0xd3, 0xe0, 0xab})
	binary.LittleEndian.PutUint64(bad[lkromTableOff+4*lkromEntrySize+8:], 1) // break a middle entry's size
	if IsLKROM(bad) {
		t.Error("IsLKROM accepted a non-magic image whose table does not tile")
	}
	zeros := make([]byte, 0x200)
	copy(zeros[0x18:], "V7  TEST") // printable tag, but table is all zero -> first offset 0 != 0x200
	if IsLKROM(zeros) {
		t.Error("IsLKROM accepted a non-magic buffer with a zero (non-tiling) table")
	}
	trailing := append(append([]byte(nil), enc...), make([]byte, 0x100)...) // junk past the table's EOF
	if IsLKROM(trailing) {
		t.Error("IsLKROM accepted a whole-file buffer whose table stops short of EOF")
	}
}

func TestLKROMNotContiguous(t *testing.T) {
	img := lkromImage(t)
	// Corrupt a MIDDLE entry's size (slot 4, naming range [0x2100,0x2200) --
	// one with both a predecessor and a successor in sorted order) so the
	// chain actually breaks; shrinking the entry naming the LAST byte range
	// wouldn't be caught, since Contiguous only checks gaps BETWEEN
	// consecutive entries, not whether the chain reaches true EOF.
	le := binary.LittleEndian
	le.PutUint64(img[lkromTableOff+4*lkromEntrySize+8:], 1)
	lk, err := ParseLKROM(img)
	if err != nil {
		t.Fatal(err)
	}
	if lk.Contiguous() {
		t.Error("expected a broken chain to be detected")
	}
}

// Offsets >= 1<<63 (a corrupt table) must leave the entry untagged, not panic.
func TestLKROMHugeOffset(t *testing.T) {
	img := lkromImage(t)
	le := binary.LittleEndian
	le.PutUint64(img[lkromTableOff:], 0xf62bc0a3d7e9a144)
	le.PutUint64(img[lkromTableOff+lkromEntrySize:], 0xffffffffffffff80)
	lk, err := ParseLKROM(img)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range lk.Entries[:2] {
		if e.Tag != "" {
			t.Errorf("slot %d: tag %q from out-of-range offset", e.TableIndex, e.Tag)
		}
	}
}

// lkromImage's BL1C@-tagged range is [0x400,0x1000) -- a 0xc00-byte body --
// immediately preceded by [0x200,0x400), a bl1HeaderSize header. BL1Range
// needs that header's own +0x4 field to independently declare the same
// 0xc00 body length before it will trust the pairing.
func TestBL1Range(t *testing.T) {
	img := lkromImage(t)
	binary.LittleEndian.PutUint32(img[0x200+4:], 0xc00)
	lk, err := ParseLKROM(img)
	if err != nil {
		t.Fatal(err)
	}
	off, size, ok := lk.BL1Range(img)
	if !ok {
		t.Fatal("BL1Range: ok=false, want true")
	}
	if off != 0x200 || size != bl1HeaderSize+0xc00 {
		t.Errorf("BL1Range = (0x%x, 0x%x), want (0x200, 0x%x)", off, size, bl1HeaderSize+0xc00)
	}
}

// lkromImage's header +0x4 field is zero by default, which does not match
// the BL1C@ entry's real 0xc00 size -- BL1Range must refuse rather than
// guess at a combined range.
func TestBL1RangeFieldMismatch(t *testing.T) {
	img := lkromImage(t)
	lk, err := ParseLKROM(img)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := lk.BL1Range(img); ok {
		t.Error("BL1Range: ok=true despite the header's +0x4 field not matching the body entry's size")
	}
}

// With UNBRICK_LKROM_SAMPLE pointing at a real decrypted lk.rom, it is read
// too, and the known-contiguous invariant must hold against the real file.
func TestRealLKROM(t *testing.T) {
	p := os.Getenv("UNBRICK_LKROM_SAMPLE")
	if p == "" {
		t.Skip("UNBRICK_LKROM_SAMPLE not set")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lk, err := ParseLKROM(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s", lk.Report())
	if !lk.Contiguous() {
		t.Error("a real image's table should tile contiguously")
	}
	if uint64(len(data)) != lk.Sorted()[len(lk.Entries)-1].Offset+lk.Sorted()[len(lk.Entries)-1].Size {
		t.Error("last entry should end at EOF")
	}
}

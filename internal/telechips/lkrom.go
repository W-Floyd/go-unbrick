package telechips

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Layout of the older "ANDROID@TCSBLBS_" bootloader image (lk.rom), confirmed
// byte-for-byte against a real decrypted Telechips TCC803x image, not
// inferred from strings alone.
//
//	0x00   "ANDROID@TCSBLBS_" -- on full-base `system_package` images these
//	       16 bytes are instead a fixed ciphertext block (the magic encrypted
//	       under the TCSB class key, a constant across every such image seen),
//	       with everything from 0x10 on left in the clear; IsLKROM recognizes
//	       those by the table's own structure, not the magic.
//	0x18   version tag, e.g. "V7  803X"
//	0x20   9 (offset uint64, size uint64) pairs, little-endian -- NOT
//	       necessarily in file order (a later table slot can name an earlier
//	       byte range than one before it), but together they tile every byte
//	       from 0x200 to EOF with no gaps and no overlaps: sorted by offset,
//	       entry[i].Offset+entry[i].Size == entry[i+1].Offset, and the last
//	       entry ends exactly at EOF. The first 0x200 bytes (this header plus
//	       the table itself) aren't named by any entry.
//
// Known components, by what's actually been found in each range on real
// images (not guaranteed present on every variant -- this is one shipped
// chip's firmware, not a spec): a small block, BL1 (ARM32, tagged
// "BL1C@..." near its own start), a header/signature block, an AArch64 EL3
// secure monitor, "LK proper" (ARM32), a few more small blocks, and a
// trailing image with its own distinct header (a `b` instruction then a
// "Ver:..." tag) -- large enough on known samples to be a second, separately
// linked payload (OP-TEE core has been found inside it), not padding.
// LKROMVersion is this LKROM codec's current behavior version, for
// pkg/analysis/cache: raise it whenever parsing changes in a way that could
// change what is reported for bytes already seen. Scoped to this file, not
// the whole telechips package, which also parses the boot-stage wrapper
// (telechips.go) and other things cache.Versions tracks separately.
const LKROMVersion = 2

const (
	lkromMagic      = "ANDROID@TCSBLBS_" // not just "ANDROID@": tcsb-boot.img starts "ANDROID@KERN"
	lkromTableOff   = 0x20
	lkromEntryCount = 9
	lkromEntrySize  = 16 // one (uint64 offset, uint64 size) pair
	lkromHeaderSize = 0x200
	// lkromMaxSize bounds what the magic-less structural check will accept as
	// a table's covered end: real lk.rom images run ~1.5-2.1 MB, so a table
	// claiming to tile far past that is a corrupt or crafted one, not an
	// image to recognize. Only used without the magic anchor; the magic path
	// has no size bound.
	lkromMaxSize = 64 << 20
)

// LKROMEntry is one of the 9 (offset, size) pairs the table at file 0x20
// names, in the order they appear in the table (not sorted by offset -- see
// LKROM.Sorted for that).
type LKROMEntry struct {
	Offset, Size uint64
	TableIndex   int // 0-8: this entry's slot in the on-disk table
	Tag          string // a short printable-ASCII run found at this entry's own start, if any (e.g. "BL1C@TCC803X", "Ver:LB__") -- empty if none
}

// LKROM is a parsed "ANDROID@TCSBLBS_" image: the version tag and the 9
// table entries.
type LKROM struct {
	VersionTag string
	Entries    []LKROMEntry // table order; use Sorted() for byte order
}

// IsLKROM reports whether head begins a TCSBLBS LK ROM image. head must cover
// at least the fixed header and table (0x20+9*16 = 0xb0 bytes). The canonical
// form starts with lkromMagic; full-base images instead carry a ciphertext
// magic (see the package doc comment), so a head whose 16 magic bytes are not
// an "ANDROID@..." prefix is accepted on the strength of its table structure
// alone -- a non-empty version tag at 0x18 and 9 entries that tile
// contiguously from 0x200 (looksLikeLKROMTable). A different "ANDROID@..."
// image (e.g. tcsb-boot.img's "ANDROID@KERN") is never an LK ROM: only the
// exact magic counts for a clear-magic image, and the ciphertext magic is
// random bytes that never share that prefix.
func IsLKROM(head []byte) bool {
	if len(head) < lkromTableOff+lkromEntryCount*lkromEntrySize {
		return false
	}
	if bytes.HasPrefix(head, []byte(lkromMagic)) {
		return true
	}
	if bytes.HasPrefix(head, []byte("ANDROID@")) {
		return false
	}
	return looksLikeLKROMTable(head)
}

// looksLikeLKROMTable reports whether buf carries a plausible TCSBLBS table
// even without the ASCII magic -- the test for an encrypted-magic image. It
// needs a non-empty printable version tag at 0x18 and the 9 (offset,size)
// table entries, sorted by offset, to tile contiguously from lkromHeaderSize:
// every size nonzero, each entry ending where the next begins, no gap or
// overlap, and the covered end within lkromMaxSize. When buf is the whole file
// (its length reaches the covered end) that end must equal EOF exactly, the
// same invariant Contiguous-plus-EOF documents; when buf is only a head buffer
// the EOF check is skipped so the carve layer can still match on a prefix.
// Nine little-endian pairs tiling exactly from 0x200 is a shape random data
// does not meet, which is what lets this stand in for the missing magic.
func looksLikeLKROMTable(buf []byte) bool {
	if printableHead(buf[0x18:lkromTableOff]) == "" {
		return false
	}
	le := binary.LittleEndian
	type span struct{ off, size uint64 }
	ents := make([]span, lkromEntryCount)
	for i := range ents {
		o := lkromTableOff + i*lkromEntrySize
		ents[i] = span{le.Uint64(buf[o:]), le.Uint64(buf[o+8:])}
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].off < ents[j].off })
	end := uint64(lkromHeaderSize)
	for _, e := range ents {
		if e.off != end || e.size == 0 || e.size > lkromMaxSize {
			return false
		}
		end += e.size
		if end > lkromMaxSize {
			return false
		}
	}
	if uint64(len(buf)) >= end {
		return end == uint64(len(buf))
	}
	return true
}

// ParseLKROM reads the whole header+table, and tags each entry from its own
// first bytes within data (data must cover the real file, not just a head
// buffer, for the tags to be found -- the table alone needs only 0xb0 bytes,
// but Size at trailing-image length means Entries past the header need the
// file itself to peek at).
func ParseLKROM(data []byte) (*LKROM, error) {
	if !IsLKROM(data) {
		return nil, errors.New("telechips: not an LK ROM image")
	}
	le := binary.LittleEndian
	lk := &LKROM{VersionTag: cstr(data[0x18:lkromTableOff])}
	for i := 0; i < lkromEntryCount; i++ {
		off := lkromTableOff + i*lkromEntrySize
		e := LKROMEntry{
			Offset:     le.Uint64(data[off:]),
			Size:       le.Uint64(data[off+8:]),
			TableIndex: i,
		}
		// Compared as uint64: an offset >= 1<<63 casts to a negative int.
		if e.Offset < uint64(len(data)) {
			end := int(e.Offset) + lkromTagScanWindow
			if end > len(data) {
				end = len(data)
			}
			e.Tag = findTag(data[e.Offset:end])
		}
		lk.Entries = append(lk.Entries, e)
	}
	return lk, nil
}

// lkromTagScanWindow is how far into each entry findTag looks: a region's own
// identifying tag isn't always its first bytes -- BL1's "BL1C@..." tag sits
// after a real ARM32 exception vector table, not at its region's start.
const lkromTagScanWindow = 256

// findTag is the first run of printable ASCII (len >= minTagLen, embedded
// single NULs allowed so a NUL-padded fixed-width tag like
// "BL1C@TCC803X\0\0\0\0" still reads as one run) found anywhere in b, trimmed
// of trailing NULs. A run has to START with a genuinely printable byte, not
// a NUL -- otherwise a stretch of zero-padding with one incidental printable
// byte nearby reads as a false tag (seen in practice: an all-but-one-byte-
// NUL region scoring a "tag" of mostly garbage).
const minTagLen = 4

func findTag(b []byte) string {
	for i := 0; i < len(b); i++ {
		if b[i] == 0 || b[i] < 0x20 || b[i] >= 0x7f {
			continue
		}
		// A continuous printable run, then OPTIONALLY trailing NUL padding --
		// never printable-NUL-printable interleaved. Binary code/data
		// regions routinely have isolated zero bytes between otherwise
		// unrelated printable-looking bytes; letting a single NUL "bridge"
		// back into more printable content (an earlier version of this
		// function did, to handle NUL-padded tags) matched that kind of
		// noise as a false tag just as often as it matched a real one.
		n := i
		for n < len(b) && b[n] >= 0x20 && b[n] < 0x7f {
			n++
		}
		if n-i >= minTagLen {
			return string(b[i:n])
		}
		for n < len(b) && b[n] == 0 {
			n++
		}
		i = n - 1 // the loop's i++ advances past the padding
	}
	return ""
}

// printableHead is the longest run of printable ASCII (or embedded single
// NULs, so a NUL-padded fixed-width tag like "BL1C@TCC803X\0\0\0\0" still
// reads as one tag) starting at b[0], trimmed of trailing NULs. Kept for
// VersionTag, which genuinely is at a fixed offset from the start of data.
func printableHead(b []byte) string {
	n := 0
	for n < len(b) && (b[n] == 0 || b[n] >= 0x20 && b[n] < 0x7f) {
		n++
	}
	return string(bytes.TrimRight(b[:n], "\x00"))
}

// Sorted is the 9 entries ordered by Offset -- the byte-range order, which
// is how the table tiles the file even though its own on-disk order can
// differ (see the package doc comment).
func (lk *LKROM) Sorted() []LKROMEntry {
	out := append([]LKROMEntry(nil), lk.Entries...)
	sort.Slice(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	return out
}

// Contiguous reports whether the sorted entries tile the file with no gaps
// or overlaps from the first entry's offset to the last entry's end -- the
// invariant found on every real image seen so far. False is worth surfacing
// to whoever's reading a report, not silently working around: it means
// either this image differs from what's documented, or the table was read
// wrong.
func (lk *LKROM) Contiguous() bool {
	s := lk.Sorted()
	for i := 1; i < len(s); i++ {
		if s[i-1].Offset+s[i-1].Size != s[i].Offset {
			return false
		}
	}
	return true
}

// bl1HeaderSize is FBOOT's (BL1's) on-disk header size. The LKROM table
// tiles BL1 as two adjacent entries -- this header, then a body entry
// tagged bl1TagPrefix -- so neither raw table entry alone is the complete
// image TCC803x's mask BootROM actually loads and verifies.
const bl1HeaderSize = 0x200

// bl1TagPrefix identifies the LKROM entry holding BL1's body. findTag's scan
// window reaches past the header's own exception-vector table into this
// prefix sitting just inside the body entry's first bytes -- it never
// matches the header entry, which has no such tag.
const bl1TagPrefix = "BL1C@"

// BL1Range reports the real, complete BL1/FBOOT image's byte range within
// the LK ROM data this table was parsed from: bl1HeaderSize bytes of header
// immediately followed by a body of whatever length the header's own +0x4
// field declares (gen5w-emus' bootrom/docs/OVERVIEW.md section 5:
// FBOOT_SIZE(x) = 0x200 + readl(x+4), confirmed against huconn/u-boot's real
// TCC803x board header) -- not just the bl1TagPrefix-tagged table entry on
// its own, which is the body alone and is bl1HeaderSize bytes short of the
// image a BootROM digest/trailer check actually covers.
//
// ok is false if no bl1TagPrefix entry exists, it has no immediate
// predecessor in byte order, that predecessor isn't exactly bl1HeaderSize
// bytes, or the header's own +0x4 field doesn't match the body entry's own
// declared size -- any of which means this image's BL1 isn't laid out the
// way every sample checked so far is, and the caller should fall back to
// the raw per-entry view rather than trust a guess.
func (lk *LKROM) BL1Range(data []byte) (offset, size uint64, ok bool) {
	sorted := lk.Sorted()
	for i, e := range sorted {
		if !strings.HasPrefix(e.Tag, bl1TagPrefix) {
			continue
		}
		if i == 0 {
			return 0, 0, false
		}
		header := sorted[i-1]
		if header.Offset+header.Size != e.Offset || header.Size != bl1HeaderSize {
			return 0, 0, false
		}
		if header.Offset+8 > uint64(len(data)) {
			return 0, 0, false
		}
		bodyLen := binary.LittleEndian.Uint32(data[header.Offset+4:])
		if uint64(bodyLen) != e.Size {
			return 0, 0, false
		}
		return header.Offset, bl1HeaderSize + uint64(bodyLen), true
	}
	return 0, 0, false
}

// Report is what recon says about a whole LK ROM image, as lines.
func (lk *LKROM) Report() []string {
	out := []string{fmt.Sprintf("LK ROM: version tag %q, %d table entries", lk.VersionTag, len(lk.Entries))}
	if !lk.Contiguous() {
		out = append(out, "WARNING: table entries don't tile the file contiguously -- this image may differ from what's documented")
	}
	for _, e := range lk.Sorted() {
		line := fmt.Sprintf("  0x%06x-0x%06x (%d bytes, table slot %d)", e.Offset, e.Offset+e.Size, e.Size, e.TableIndex)
		if e.Tag != "" {
			line += fmt.Sprintf("  tag %q", e.Tag)
		}
		out = append(out, line)
	}
	return out
}

// Package headunittest builds a small Hyundai/Kia update package for tests.
package headunittest

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"

	"github.com/W-Floyd/go-unbrick/internal/bootimg"
)

// Lines is what Files says about itself.
var Lines = []string{
	"Build:  TEST.USA.1000.V001.002",
	"Components:",
	"  modem 01T [boot 01J] (vzw)",
	"  GPS u-blox ADR_5.17",
	"Modem firmware: ARM, testQ (vzw)",
	"Kernel: Linux version 4.14.0-test (a@b) #1",
	"Kernel arch: 32-bit ARM (zImage)",
	"Kernel config: 2 options, ARCH_TCC803X, dm-verity",
	"Kernel cmdline: console=null",
	"Boot posture:",
	"  /system ro, no verify flag (dm-verity is built into the kernel)",
	"  debuggable (adb root permitted)",
	"LK TA references: secure-storage (libtsm_securestorage.so, tsmd) (14be5fc2-2dca-4f4b-8575-f50cc82716be)",
}

// Image is a file a package carries encrypted, as Enc.
type Image struct {
	Enc, Name string
	Data      []byte
}

// Files are the package's plain files, and Images its encrypted ones, not yet encrypted.
func Files() map[string][]byte {
	return map[string][]byte{
		"update.info":                 []byte("SWVERSION - TEST.USA.1000.V001.002\n"),
		"modem/vzw/modem_version.txt": []byte("boot:01J, modem:01T\n"),
		"gps/ublox/ublox.txt":         []byte("ADR_5.17\n"),
	}
}

func Images() []Image {
	uuid := []byte{0xc2, 0x5f, 0xbe, 0x14, 0xca, 0x2d, 0x4b, 0x4f, 0x85, 0x75, 0xf5, 0x0c, 0xc8, 0x27, 0x16, 0xbe}
	return []Image{
		{"enc_system/enc_boot.img", "boot.img", bootImage()},
		{"enc_system/enc_lk.rom", "lk.rom", append(append([]byte("ANDROID@TCSBLBS_"), make([]byte, 4096)...), uuid...)},
	}
}

// Firmware is modem/vzw/NON-HLOS.ubi's modem image, split as modem.mdt and modem.b00.
func Firmware() map[string][]byte {
	seg := []byte("QC_IMAGE_VERSION_STRING=X-1\x00IMAGE_VARIANT_STRING=testQ\x00")
	seg = append(seg, make([]byte, 64)...)
	const phoff, phend = 0x34, 0x34 + 32
	h := make([]byte, phend)
	copy(h, "\x7fELF\x01\x01\x01")
	le := binary.LittleEndian
	le.PutUint16(h[0x10:], 2)  // executable
	le.PutUint16(h[0x12:], 40) // ARM
	le.PutUint32(h[0x14:], 1)
	le.PutUint32(h[0x1c:], phoff)
	le.PutUint16(h[0x28:], phoff)
	le.PutUint16(h[0x2a:], 32)
	le.PutUint16(h[0x2c:], 1)
	ph := h[phoff:]
	le.PutUint32(ph[0:], 1) // PT_LOAD
	le.PutUint32(ph[4:], phend)
	le.PutUint32(ph[16:], uint32(len(seg)))
	le.PutUint32(ph[20:], uint32(len(seg)))
	return map[string][]byte{"modem.mdt": h, "modem.b00": seg}
}

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// Kernel is boot.img's kernel section.
func Kernel() []byte {
	plain := append([]byte("\x00Linux version 4.14.0-test (a@b) #1\n\x00IKCFG_ST"), gz([]byte("CONFIG_ARCH_TCC803X=y\nCONFIG_DM_VERITY=y\n"))...)
	z := make([]byte, 0x40)
	binary.LittleEndian.PutUint32(z[0x24:], bootimg.ZImageMagic)
	return append(z, gz(append(plain, "IKCFG_ED"...))...)
}

// Ramdisk is the files of boot.img's ramdisk.
func Ramdisk() map[string][]byte {
	return map[string][]byte{
		"default.prop": []byte("ro.secure=1\nro.debuggable=1\n"),
		"fstab.test":   []byte("/dev/x /system ext4 ro wait\n"),
	}
}

func cpio(files map[string][]byte) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	add := func(name string, mode int, data []byte) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name + "\x00")
		pad()
		b.Write(data)
		pad()
	}
	for name, data := range files {
		add(name, 0o100644, data)
	}
	add("TRAILER!!!", 0, nil)
	return b.Bytes()
}

func bootImage() []byte {
	const page = 2048
	h := make([]byte, page)
	copy(h, "ANDROID!")
	kernel, ramdisk := Kernel(), gz(cpio(Ramdisk()))
	binary.LittleEndian.PutUint32(h[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(h[16:], uint32(len(ramdisk)))
	binary.LittleEndian.PutUint32(h[36:], page)
	copy(h[64:], "console=null")
	for _, s := range [][]byte{kernel, ramdisk} {
		h = append(h, s...)
		h = append(h, make([]byte, (page-len(h)%page)%page)...)
	}
	return h
}

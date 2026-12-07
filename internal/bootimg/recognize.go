package bootimg

import (
	"path/filepath"
	"strings"

	"github.com/W-Floyd/go-unbrick/internal/filetype"
)

// KernelNamed says a file's name is the conventional one of a kernel image: how a
// raw ARM Image, which has no header to know it by, is told from other binaries.
func KernelNamed(path string) bool {
	switch b := strings.ToLower(filepath.Base(path)); {
	case b == "image", b == "zimage", b == "uimage", b == "vmlinux", b == "vmlinuz", b == "kernel.out":
		return true
	case strings.HasPrefix(b, "image."), strings.HasPrefix(b, "vmlinux."), strings.HasPrefix(b, "zimage."):
		return !notKernelExt[filepath.Ext(b)] // image.dat is a key file, image.png a picture
	}
	return false
}

// notKernelExt are the extensions of files that are never a kernel, whatever they are called.
var notKernelExt = map[string]bool{
	".dat": true, ".txt": true, ".md": true, ".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true,
	".bmp": true, ".svg": true, ".ini": true, ".cfg": true, ".conf": true, ".json": true, ".xml": true, ".hex": true,
	".log": true, ".zip": true, ".tar": true, ".html": true, ".csv": true, ".sha256": true, ".sig": true,
}

// looksBinaryKernelSized says head could be the start of a kernel by what it is, when only its name says
// so: not text, and not a few bytes.
func looksBinaryKernelSized(head []byte) bool {
	if len(head) < 64 {
		return false
	}
	ok, _ := filetype.Text(head)
	return !ok
}

// KernelLabel is a type label for a kernel recognised by its header or its name.
func KernelLabel(name string, head []byte) (string, bool) {
	switch {
	case IsAArch64Image(head):
		return "ARM64 Linux kernel", true
	case IsZImage(head):
		return "ARM zImage", true
	case KernelNamed(name) && !filetype.HighEntropy(head) && looksBinaryKernelSized(head):
		return "Linux kernel image", true
	}
	return "", false
}

// KernelRecognizer is KernelLabel as a pkg/analysis/recognize.Recognizer. Its
// Report is nil: the CLI's full kernel report is dispatched separately, off
// IsAArch64Image/IsZImage directly.
type KernelRecognizer struct{}

func (KernelRecognizer) Name() string { return "kernel-label" }

func (KernelRecognizer) Version() int { return 1 }

func (KernelRecognizer) Claims(name string, head []byte) bool {
	_, ok := KernelLabel(name, head)
	return ok
}

func (KernelRecognizer) Label(name string, head []byte) string {
	l, _ := KernelLabel(name, head)
	return l
}

func (KernelRecognizer) Summary(name string, head, data []byte) string { return "" }

func (KernelRecognizer) Report(path, name string, head, data []byte) []string { return nil }

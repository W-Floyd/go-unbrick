package facts

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/W-Floyd/go-unbrick/internal/headunit/headunittest"
)

// tree is a Package of files by full name. A name below a file's makes that file a
// container.
type tree map[string][]byte

func (t tree) List(dir string) ([]Member, error) {
	at := map[string]bool{}
	for name := range t {
		rest, ok := name, true
		if dir != "" {
			rest, ok = strings.CutPrefix(name, dir+"/")
		}
		if ok {
			seg, _, _ := strings.Cut(rest, "/")
			at[seg] = true
		}
	}
	if len(at) == 0 {
		return nil, fs.ErrNotExist
	}
	var out []Member
	for seg := range at {
		_, file := t[strings.TrimPrefix(dir+"/"+seg, "/")]
		out = append(out, Member{seg, !file})
	}
	return out, nil
}

var errBroken = errors.New("broken")

func (t tree) Open(name string) (io.ReaderAt, int64, error) {
	b, ok := t[name]
	if !ok {
		return nil, 0, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if b == nil {
		return nil, 0, errBroken
	}
	return bytes.NewReader(b), int64(len(b)), nil
}

// hkmc is headunittest's package with only the files its containers hold: not the
// kernel's config or the joined modem image, which go-unbrick's carver adds.
func hkmc() tree {
	t := tree(headunittest.Files())
	for _, im := range headunittest.Images() {
		t[im.Enc] = []byte("ciphertext")
		t[im.Enc+"/"+im.Name] = im.Data
	}
	const boot = "enc_system/enc_boot.img/boot.img"
	t[boot+"/kernel"] = headunittest.Kernel()
	for name, b := range headunittest.Ramdisk() {
		t[boot+"/ramdisk/"+name] = b
	}
	t["modem/vzw/NON-HLOS.ubi"] = []byte("UBI#")
	for name, b := range headunittest.Firmware() {
		t["modem/vzw/NON-HLOS.ubi/modem/image/"+name] = b
	}
	return t
}

func TestLearn(t *testing.T) {
	broken := hkmc()
	broken["gps/ublox/ublox.txt"] = nil
	locked := tree(headunittest.Files())
	for _, im := range headunittest.Images() {
		locked[im.Enc] = []byte("ciphertext")
	}
	for _, c := range []struct {
		name string
		pkg  Package
		want []string
		err  error
	}{
		{"decrypted", hkmc(), headunittest.Lines, nil},
		{"no key", locked, headunittest.Lines[:4], nil},
		{"unreadable file", broken, slices.Concat(headunittest.Lines[:1], []string{"Components: modem 01T [boot 01J] (vzw)"}, headunittest.Lines[4:]), errBroken},
		{"no vendor's", tree{"a/b.txt": []byte("x")}, nil, nil},
	} {
		rep, err := Learn(context.Background(), c.pkg)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.err)
		}
		if rep == nil || !slices.Equal(rep.Lines, c.want) {
			t.Errorf("%s: got %+v\nwant lines %q", c.name, rep, c.want)
		}
	}
	rep, _ := Learn(context.Background(), hkmc())
	if want := (Fact{"software_version", "TEST.USA.1000.V001.002", "update.info"}); !slices.Contains(rep.Facts, want) {
		t.Errorf("no %+v in %+v", want, rep.Facts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rep, err := Learn(ctx, hkmc()); rep != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v, %v", rep, err)
	}
}

// The package is for programs with their own storage: it must not bring go-unbrick's
// readers, or ssh, with it.
func TestNeedsNoReaders(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, bad := range []string{"internal/infile", "internal/carve", "internal/srcfile", "internal/vendor", "crypto/ssh"} {
			if strings.HasSuffix(dep, bad) {
				t.Errorf("depends on %s", dep)
			}
		}
	}
}

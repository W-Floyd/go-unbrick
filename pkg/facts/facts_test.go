package facts

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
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
	if want := (Fact{"software_version", "TEST.USA.1000.V001.002", "update.info", false}); !slices.Contains(rep.Facts, want) {
		t.Errorf("no %+v in %+v", want, rep.Facts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rep, err := Learn(ctx, hkmc()); rep != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v, %v", rep, err)
	}
}

// A package's keys are in a report only if asked for.
func TestLearnSecrets(t *testing.T) {
	const key, iv = "00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"
	raw, _ := hex.DecodeString(iv)
	const etc = "enc_system/enc_system.ext4/system.ext4/etc/"
	for _, c := range []struct {
		name  string
		files tree // over hkmc's
		err   error
	}{
		{"text and raw", tree{etc + "image.dat": []byte(key + "\n"), etc + "iv.dat": raw}, nil},
		{"with an error", tree{etc + "image.dat": []byte(key), etc + "iv.dat": raw, "gps/ublox/ublox.txt": nil}, errBroken},
	} {
		pkg := hkmc()
		pkg["enc_system/enc_system.ext4"] = []byte("ciphertext")
		maps.Copy(pkg, c.files)
		for _, opts := range [][]Option{nil, {WithSecrets()}} {
			rep, err := Learn(context.Background(), pkg, opts...)
			if !errors.Is(err, c.err) {
				t.Errorf("%s: err %v, want %v", c.name, err, c.err)
			}
			b, _ := json.Marshal(rep)
			all := fmt.Sprintf("%s %+v %v", b, rep, err)
			for _, secret := range []string{key, iv, string(raw)} {
				if want := opts != nil && secret != string(raw); strings.Contains(all, secret) != want {
					t.Errorf("%s, %d options: %q in the report: %v, want %v\n%s", c.name, len(opts), secret, !want, want, all)
				}
			}
			for name, label := range map[string]string{"image_key": "Image key (etc/image.dat)", "image_iv": "Image IV (etc/iv.dat)"} {
				i := slices.IndexFunc(rep.Facts, func(f Fact) bool { return f.Name == name })
				if i < 0 || !rep.Facts[i].Secret || (rep.Facts[i].Value == Found) != (opts == nil) {
					t.Errorf("%s, %d options: %s: %+v", c.name, len(opts), name, rep.Facts)
				} else if l := label + ": " + rep.Facts[i].Value; !slices.Contains(rep.Lines, l) {
					t.Errorf("%s, %d options: no line %q in %q", c.name, len(opts), l, rep.Lines)
				}
			}
		}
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

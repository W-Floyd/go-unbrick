package headunit

import (
	"testing"

	"github.com/W-Floyd/go-unbrick/internal/facts"
	"github.com/W-Floyd/go-unbrick/internal/headunit/headunittest"
)

func TestKernelArchUserspace(t *testing.T) {
	const boot, system = "enc_system/enc_boot.img", "enc_system/enc_system.ext4"
	arm64 := make([]byte, 0x40)
	copy(arm64[0x38:], "ARM\x64")
	for _, c := range []struct {
		name   string
		kernel []byte
		system []string // what List gives for the system image
		want   string
	}{
		{"by path", arm64, []string{"build.prop", "lib64/libc.so"}, "64-bit AArch64 (Image); has lib64"},
		{"by directory", arm64, []string{"build.prop", "lib64"}, "64-bit AArch64 (Image); has lib64"},
		{"another name", arm64, []string{"lib64.txt", "lib/lib64/x"}, "64-bit AArch64 (Image); no lib64 — disagrees"},
		{"32-bit", headunittest.Kernel(), []string{"lib/libc.so"}, "32-bit ARM (zImage); no lib64"},
		{"not opened", arm64, nil, "64-bit AArch64 (Image)"},
	} {
		files := map[string][]byte{"update.info": nil, boot + "/boot.img": {}, boot + "/boot.img/kernel": c.kernel}
		bag := facts.NewBag()
		LearnHKMC(Access{
			Names: map[string]bool{"update.info": true, boot: true, system: true},
			Read:  func(n string) []byte { return files[n] },
			List: func(d string) []string {
				if d == system+"/system.ext4" {
					return c.system
				}
				return nil
			},
			Decrypts: func() bool { return true },
		}, bag)
		if got, _ := facts.Get(bag, KernelArch); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

package headunit

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"

	"github.com/W-Floyd/go-unbrick/internal/bootimg"
)

func TestParseUpdateInfo(t *testing.T) {
	if got := ParseUpdateInfo([]byte("SWVERSION - ECOKMC.USA.1001.V015.012\n\n./system\n")); got != "ECOKMC.USA.1001.V015.012" {
		t.Errorf("got %q", got)
	}
	if ParseUpdateInfo([]byte("nothing")) != "" {
		t.Error("matched without SWVERSION")
	}
}

func TestParseModemVersion(t *testing.T) {
	got := ParseModemVersion([]byte("boot:01J_BBOOT, modem:01T_WVZW, gw:37\n"))
	if want := "01T_WVZW [boot 01J_BBOOT, gw 37]"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if ParseModemVersion([]byte("boot:x")) != "" {
		t.Error("matched without modem")
	}
}

func TestZImageKernelVersion(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("junk\x00Linux version 3.18.24-tcc (a@b) #1\nmore"))
	w.Close()
	z := make([]byte, 0x40)
	binary.LittleEndian.PutUint32(z[0x24:], bootimg.ZImageMagic)
	z = append(z, gz.Bytes()...)
	z = append(z, 0, 0, 0, 0)
	if got := ZImageKernelVersion(z); got != "Linux version 3.18.24-tcc (a@b) #1" {
		t.Errorf("got %q", got)
	}
	if ZImageKernelVersion(gz.Bytes()) != "" {
		t.Error("matched a non-zImage")
	}
}

func TestSummarizeKernelConfig(t *testing.T) {
	cfg := "# CONFIG_X is not set\nCONFIG_ARCH_TCC=y\nCONFIG_ARCH_TCC803X=y\nCONFIG_DM_VERITY=y\nCONFIG_SECURITY_SELINUX=y\nCONFIG_OFF=n\n"
	want := "4 options, ARCH_TCC803X, dm-verity, SELinux"
	if got := SummarizeKernelConfig([]byte(cfg)); got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if SummarizeKernelConfig([]byte("# nothing")) != "" {
		t.Error("summarised an empty config")
	}
}

func TestSummarizePosture(t *testing.T) {
	fstab := []byte("/dev/block/by-name/system /system ext4 ro,nodev wait\n" +
		"/dev/block/by-name/data /data ext4 noatime wait,check,encryptable=/dev/block/by-name/userdata\n")
	props := []byte("ro.adb.secure=1\nro.secure=1\nro.debuggable=1\npersist.sys.usb.config=host,adb\n")
	got := SummarizePosture([][]byte{fstab}, props, "console=null androidboot.selinux=disabled", true)
	want := "/system ro, no verify flag (dm-verity is built into the kernel); /data encryptable; adb needs authorization; debuggable (adb root permitted); usb host,adb; SELinux disabled"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	verified := []byte("/dev/x /system ext4 ro wait,verify\n")
	if got := SummarizePosture([][]byte{verified}, nil, "", false); got != "/system ro, verity enforced" {
		t.Errorf("verity: %q", got)
	}
}

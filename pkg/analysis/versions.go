package analysis

import (
	"github.com/W-Floyd/go-unbrick/internal/blankflash"
	"github.com/W-Floyd/go-unbrick/internal/bootelf"
	"github.com/W-Floyd/go-unbrick/internal/bootimg"
	"github.com/W-Floyd/go-unbrick/internal/carve"
	"github.com/W-Floyd/go-unbrick/internal/dex"
	"github.com/W-Floyd/go-unbrick/internal/dtbo"
	"github.com/W-Floyd/go-unbrick/internal/fdt"
	"github.com/W-Floyd/go-unbrick/internal/filetype"
	"github.com/W-Floyd/go-unbrick/internal/headunit"
	"github.com/W-Floyd/go-unbrick/internal/qcdt"
	"github.com/W-Floyd/go-unbrick/internal/secboot"
	"github.com/W-Floyd/go-unbrick/internal/telechips"
	"github.com/W-Floyd/go-unbrick/internal/ubi"
	"github.com/W-Floyd/go-unbrick/internal/ubifs"
	"github.com/W-Floyd/go-unbrick/internal/vendor"
	"github.com/W-Floyd/go-unbrick/pkg/analysis/cache"
)

// Registered on import rather than by a call: an embedder that never made the call got every one of these as 0, so
// a bump of any of them never invalidated what it had cached. "facts" stays with the CLI, which owns its graph.
func init() {
	cache.VersionFuncs["filetype"] = func() int { return filetype.Version }
	cache.VersionFuncs["dtbo"] = func() int { return dtbo.Version }
	cache.VersionFuncs["fdt"] = func() int { return fdt.Version }
	cache.VersionFuncs["ubi"] = func() int { return ubi.Version }
	cache.VersionFuncs["ubifs"] = func() int { return ubifs.Version }
	cache.VersionFuncs["qcdt"] = func() int { return qcdt.Version }
	cache.VersionFuncs["bootimg"] = func() int { return bootimg.Version }
	cache.VersionFuncs["blankflash"] = func() int { return blankflash.SingleImageVersion }
	cache.VersionFuncs["bootelf"] = func() int { return bootelf.Version }
	cache.VersionFuncs["secboot"] = func() int { return secboot.Version }
	cache.VersionFuncs["lkrom"] = func() int { return telechips.LKROMVersion }
	cache.VersionFuncs["carve-containers"] = func() int { return carve.FormatsVersion }
	cache.VersionFuncs["dex"] = func() int { return dex.Version }
	cache.VersionFuncs["headunit"] = func() int { return headunit.Version }
	cache.VersionFuncs["alpine"] = func() int { return vendor.AlpineVersion }
	cache.VersionFuncs["neusoft"] = func() int { return vendor.NeusoftVersion }
}

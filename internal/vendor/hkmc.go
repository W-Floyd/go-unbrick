package vendor

import (
	"regexp"

	"github.com/W-Floyd/go-unbrick/internal/blankflash"
	"github.com/W-Floyd/go-unbrick/internal/facts"
	"github.com/W-Floyd/go-unbrick/internal/headunit"
)

// hkmc: Hyundai Motor Group head-unit firmware (Kia/Hyundai/Genesis). Only
// package facts are read from it; it has no recovery path.
type hkmc struct{}

func init() { Register(hkmc{}) }

func (hkmc) ID() string                 { return "hkmc" }
func (hkmc) Platform() string           { return "" }
func (hkmc) OEMIDs() []string           { return nil }
func (hkmc) CanIngest(path string) bool { return false }

func (hkmc) IngestDonor(string) (*blankflash.Donor, error) { return nil, ErrUnsupported }
func (hkmc) HarvestStock(TargetSource) (*blankflash.Target, error) {
	return nil, ErrUnsupported
}
func (hkmc) Assemble(*blankflash.Donor, *blankflash.Target, AssembleOptions) (*blankflash.ForgeResult, error) {
	return nil, ErrUnsupported
}

// LearnPackage implements PackageLearner.
func (hkmc) LearnPackage(pkg PackageAccess, bag *facts.Bag) { headunit.LearnHKMC(pkg, bag) }

// KeyFilePatterns is where a package may keep its keys (headunit.ImageKey): its updater's etc/ in
// the system image, the recovery's copy of them, the recovery ramdisk's, which one is in varies as
// the keys rotate.
func (hkmc) KeyFilePatterns() []*regexp.Regexp {
	return []*regexp.Regexp{regexp.MustCompile(`(^|/)(iv|image)\.dat$`)}
}

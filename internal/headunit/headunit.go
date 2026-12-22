// Package headunit reads facts out of car head-unit packages: Hyundai/Kia/Genesis
// updates, Mobis open-source releases, and the Telechips bootloader sources in
// them. It reads through Access alone, and must not depend on how a package is
// opened (internal/infile, internal/carve, internal/srcfile): pkg/facts offers it
// to programs that have their own storage.
package headunit

import "github.com/W-Floyd/go-unbrick/internal/facts"

// Version is raised when a reader reports something else for the same package: cached
// recon reports are kept under it. Labels are not: a change to ParseUpdateInfo, which
// labels update.info, must also raise vendor.HKMCRecognizer's (hkmc-artifact).
const Version = 1

// Access is what may be read of a package without knowing how it is opened: its
// member names, a member's bytes (nil if absent), and whether encrypted members can
// be read through (a key is loaded). Read may load keys as a side effect, so
// Decrypts is asked after the first Read.
//
// A name may go on into a member that is itself a container, as `unbrick ls` spells
// it: "enc_system/enc_boot.img/boot.img/ramdisk/default.prop".
type Access struct {
	Names    map[string]bool
	Read     func(name string) []byte
	List     func(dir string) []string // names inside a member that is itself a container, deeper ones maybe with slashes
	Decrypts func() bool
}

// LearnMobis reads a Mobis source release: its components, product and dates, what
// its notices say Mobis changed, and how its bootloader verifies an update.
func LearnMobis(pkg Access, bag *facts.Bag) {
	learnSourceRelease(pkg, bag)
	learnUpdateVerify(pkg, bag)
}

// Learn runs every reader. A package that is not a reader's adds nothing.
func Learn(pkg Access, bag *facts.Bag) {
	LearnHKMC(pkg, bag)
	LearnMobis(pkg, bag)
	LearnTelechips(pkg, bag)
}

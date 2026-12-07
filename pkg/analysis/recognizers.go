package analysis

import (
	"sync"

	"github.com/W-Floyd/go-unbrick/internal/androidkeys"
	"github.com/W-Floyd/go-unbrick/internal/npkg"
	"github.com/W-Floyd/go-unbrick/internal/pemfile"
	"github.com/W-Floyd/go-unbrick/internal/unixauth"
	"github.com/W-Floyd/go-unbrick/internal/vendor"
	"github.com/W-Floyd/go-unbrick/pkg/analysis/recognize"
)

// KeyRecognizers are the built-in recognizers for keys and credentials files,
// in precedence order.
func KeyRecognizers() []recognize.Recognizer {
	return []recognize.Recognizer{
		androidkeys.Recognizer{},
		unixauth.Recognizer{},
		pemfile.Recognizer{},
	}
}

// VendorRecognizers are the built-in recognizers for vendors' own formats, in
// precedence order. npkg precedes HKMC: HKMC's recognizer has its own npkg
// case, which would otherwise make npkg's unreachable.
func VendorRecognizers() []recognize.Recognizer {
	return []recognize.Recognizer{
		vendor.MotorolaRecognizer{},
		npkg.Recognizer{},
		vendor.HKMCRecognizer{},
		vendor.TelechipsArtifactRecognizer{},
		vendor.FSGRecognizer{},
		vendor.QcomRecognizer{},
		vendor.MediatekRecognizer{},
		vendor.SamsungPITRecognizer{},
	}
}

var recognizersOnce sync.Once

// UseRecognizers registers KeyRecognizers then VendorRecognizers into
// recognize.Default. Register an embedder's own recognizers before calling it
// to take precedence over them, after to only fill gaps.
func UseRecognizers() {
	recognizersOnce.Do(func() {
		for _, r := range append(KeyRecognizers(), VendorRecognizers()...) {
			recognize.Default.Register(r)
		}
	})
}

package analysis

import (
	"sync"

	"github.com/W-Floyd/go-unbrick/internal/aeskeys"
	"github.com/W-Floyd/go-unbrick/internal/androidkeys"
	"github.com/W-Floyd/go-unbrick/internal/bootimg"
	"github.com/W-Floyd/go-unbrick/internal/lp"
	"github.com/W-Floyd/go-unbrick/internal/npkg"
	"github.com/W-Floyd/go-unbrick/internal/pemfile"
	"github.com/W-Floyd/go-unbrick/internal/unixauth"
	"github.com/W-Floyd/go-unbrick/internal/vendor"
	"github.com/W-Floyd/go-unbrick/pkg/analysis/recognize"
)

// Recognizers are the built-in recognizers, in precedence order. npkg precedes
// HKMC: HKMC's recognizer has its own npkg case, which would otherwise make
// npkg's unreachable.
func Recognizers() []recognize.Recognizer {
	return []recognize.Recognizer{
		bootimg.KernelRecognizer{},
		lp.Recognizer{},
		androidkeys.Recognizer{},
		unixauth.Recognizer{},
		pemfile.Recognizer{},
		aeskeys.HexRecognizer{},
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

// UseRecognizers registers Recognizers into recognize.Default. Register an
// embedder's own recognizers before calling it to take precedence over them,
// after to only fill gaps.
func UseRecognizers() {
	recognizersOnce.Do(func() {
		for _, r := range Recognizers() {
			recognize.Default.Register(r)
		}
	})
}

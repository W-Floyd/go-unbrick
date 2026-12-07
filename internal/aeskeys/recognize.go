package aeskeys

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

// Known names the loaded secret whose key or IV is b.
func Known(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	for _, s := range Secrets() {
		if bytes.Equal(s.Key, b) || bytes.Equal(s.IV, b) {
			return strings.TrimSuffix(s.Name, " (zero IV)"), true
		}
	}
	return "", false
}

// MarkNew styles a value Status finds in no loaded secret.
var MarkNew = func(s string) string { return s }

// Status is v, the text of key or IV bytes b, marked as known (and as which
// secret) or as new.
func Status(v string, b []byte) string {
	if name, ok := Known(b); ok {
		return v + " — known: " + name
	}
	return MarkNew(v + " — NEW")
}

// hexValue is the bytes of a file that is one hex string of a key or IV length
// (iv.dat, image.dat), with ok false for anything else.
func hexValue(head []byte) ([]byte, bool) {
	t := strings.TrimSpace(string(head))
	if len(t) != 32 && len(t) != 48 && len(t) != 64 {
		return nil, false
	}
	b, err := hex.DecodeString(t)
	return b, err == nil
}

// HexRecognizer claims a file that is one hex key or IV, and reports whether
// a loaded secret already has it.
type HexRecognizer struct{}

func (HexRecognizer) Name() string { return "hex-value" }

func (HexRecognizer) Version() int { return 1 }

func (HexRecognizer) Claims(name string, head []byte) bool {
	_, ok := hexValue(head)
	return ok
}

func (HexRecognizer) Label(name string, head []byte) string {
	b, _ := hexValue(head)
	return fmt.Sprintf("hex key or IV (%d bytes)", len(b))
}

func (HexRecognizer) Summary(name string, head, data []byte) string { return "" }

func (HexRecognizer) Report(path, name string, head, data []byte) []string {
	b, ok := hexValue(head)
	if !ok {
		return nil
	}
	return []string{Status(hex.EncodeToString(b), b)}
}

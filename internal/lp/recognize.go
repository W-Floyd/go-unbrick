package lp

// Recognizer is IsSuper as a pkg/analysis/recognize.Recognizer. Its Report is
// nil: the CLI prints a super's partition map only for a sparse-chunk series,
// a separate dispatch path.
type Recognizer struct{}

func (Recognizer) Name() string { return "lp-super" }

func (Recognizer) Version() int { return 1 }

func (Recognizer) Claims(name string, head []byte) bool { return IsSuper(head) }

func (Recognizer) Label(name string, head []byte) string { return "super metadata" }

func (Recognizer) Summary(name string, head, data []byte) string { return "" }

func (Recognizer) Report(path, name string, head, data []byte) []string { return nil }

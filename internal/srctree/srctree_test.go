package srctree

import (
	"fmt"
	"testing"
)

func TestIs(t *testing.T) {
	var src, fw []string
	for i := range minMembers {
		src = append(src, fmt.Sprintf("tree/d%d/f.c", i))
		fw = append(fw, fmt.Sprintf("img%d.bin", i))
	}
	if !Is(src) || Is(fw) || Is(src[:10]) {
		t.Error("source tree detection")
	}
}

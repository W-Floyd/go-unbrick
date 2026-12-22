// Package srctree tells a source release from a firmware package by its member names.
package srctree

import "strings"

// minMembers is how many members make an archive a source tree rather than a
// firmware package, which holds tens of images.
const minMembers = 2000

var exts = map[string]bool{
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".hh": true, ".hpp": true, ".cxx": true,
	".S": true, ".s": true, ".py": true, ".js": true, ".java": true, ".kt": true, ".rs": true,
	".go": true, ".sh": true, ".txt": true, ".html": true, ".css": true, ".json": true,
	".xml": true, ".dts": true, ".dtsi": true, ".mk": true, ".cmake": true, ".md": true,
}

// Is says names are a source release: thousands of members, mostly source files.
// Reading each member of one for firmware facts finds nothing and costs a directory
// parse per member.
func Is(names []string) bool {
	if len(names) < minMembers {
		return false
	}
	src := 0
	for _, n := range names {
		if i := strings.LastIndexByte(n, '.'); i >= 0 && exts[n[i:]] {
			src++
		}
	}
	return src*2 > len(names)
}

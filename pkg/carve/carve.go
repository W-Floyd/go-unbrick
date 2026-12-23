// Package carve is what a program outside this module needs to add its own
// container formats to the engine: the node and expander types, the
// constructors an Expand uses for its children, and registration; and to have
// pkg/facts read a package through it. The rest of the carver stays internal.
package carve

import (
	"io"

	ic "github.com/W-Floyd/go-unbrick/internal/carve"
)

type (
	// Node is one file in the tree an input opens into.
	Node = ic.Node
	// Expander lists the children of the format it claims.
	Expander = ic.Expander
)

// ErrNotFS is returned by Node.FS for a node that is not a filesystem.
var ErrNotFS = ic.ErrNotFS

// Register adds expanders after those already registered, the built-in
// formats included: the first whose Match accepts a node expands it.
func Register(es ...Expander) { ic.Register(es...) }

// Prepend adds expanders ahead of all registered so far, the built-in formats
// included.
func Prepend(es ...Expander) { ic.Prepend(es...) }

// FromReaderAt makes a node of bytes at random.
func FromReaderAt(name string, ra io.ReaderAt, size int64) *Node {
	return ic.FromReaderAt(name, ra, size)
}

// FromContent is FromReaderAt for bytes that a content store calls id: two such nodes hold
// the same bytes if and only if their ids are equal, so comparing them reads neither. All
// the nodes of a comparison made this way must be from one store.
func FromContent(name string, ra io.ReaderAt, size int64, id string) *Node {
	return ic.FromContent(name, ra, size, id)
}

// FromBytes makes a node of bytes in memory.
func FromBytes(name string, b []byte) *Node { return ic.FromBytes(name, b) }

// FromStream makes a node that can only be read in order.
func FromStream(name string, size int64, open func() (io.ReadCloser, error)) *Node {
	return ic.FromStream(name, size, open)
}

// Open opens a file, image or package on disk as a node.
func Open(path string) (*Node, error) { return ic.Open(path) }

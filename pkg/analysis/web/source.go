package web

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/W-Floyd/go-unbrick/pkg/analysis"
)

// BrowseSource is where BrowseHandler's levels come from; *analysis.Browser is one. It is
// called by several requests at once.
//
// An entry of another source needs a Name, a Size (-1 for a directory), what kind it is
// (Dir, Container, Text, Image, Openable and Label; analysis.FileEntry says most of it) and,
// for a file, Content. The handler sets Path, and applies --match and --grep itself.
type BrowseSource interface {
	// LevelAt is the level at a path of entry names from the top; analysis.ErrNoSuchEntry
	// if there is none. The handler does not change it.
	LevelAt(path []string) (*analysis.BrowseLevel, error)
}

// selfFiltering is a source that applies --match and --grep itself: *analysis.Browser.
type selfFiltering interface {
	SetFilters(match, grep *regexp.Regexp, depth int) error
}

// source is the levels to answer a request from, under its filters.
func (s *browseServer) source(match, grep string) (BrowseSource, error) {
	key := match + "\x00" + grep
	// Held for all of it, not just the check: a page's first requests can land before any
	// has finished, and SetFilters is not to be called twice at once.
	s.filterMu.Lock()
	defer s.filterMu.Unlock()
	if s.cur != nil && key == s.curFilter {
		return s.cur, nil
	}
	compile := func(name, expr string) (*regexp.Regexp, error) {
		if expr == "" {
			return nil, nil
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return re, nil
	}
	matchRe, err := compile("match", match)
	if err != nil {
		return nil, err
	}
	grepRe, err := compile("grep", grep)
	if err != nil {
		return nil, err
	}
	next := s.src
	if b, ok := s.src.(selfFiltering); !ok {
		next = &filtered{src: s.src, match: matchRe, grep: grepRe, holds: map[string]bool{}}
	} else if key != s.curFilter { // not before a first filter: it lists the input again
		if err := b.SetFilters(matchRe, grepRe, analysis.BrowseDepth); err != nil {
			return nil, err
		}
	}
	s.cur, s.curFilter = next, key
	return next, nil
}

// grepMaxFile is the most of a file searched, as for a Browser.
const grepMaxFile = 64 << 20

// filtered is a source's levels with their entries' paths set, and only the entries that
// are, or hold, a match: the rule analysis.BrowseMatch and BrowseGrep have for a Browser.
type filtered struct {
	src         BrowseSource
	match, grep *regexp.Regexp

	mu    sync.Mutex
	holds map[string]bool // by path and depth
}

func (f *filtered) LevelAt(path []string) (*analysis.BrowseLevel, error) {
	l, err := f.list(path)
	if err != nil || f.match == nil && f.grep == nil {
		return l, err
	}
	l.Entries = slices.DeleteFunc(l.Entries, func(e analysis.BrowseEntry) bool {
		return !f.keep(path, e, analysis.BrowseDepth)
	})
	return l, nil
}

// list is a copy of the source's level, with paths.
func (f *filtered) list(path []string) (*analysis.BrowseLevel, error) {
	src, err := f.src.LevelAt(path)
	if err != nil {
		return nil, err
	}
	l := *src
	l.Entries = slices.Clone(l.Entries)
	if l.Path = ""; len(path) > 0 {
		l.Path = strings.Join(path, "/") + "/"
	}
	for i := range l.Entries {
		l.Entries[i].Path = l.Path + l.Entries[i].Name
	}
	return &l, nil
}

// keep reports whether e, in the level at path, is or holds a match, going depth
// containers into it to look.
func (f *filtered) keep(path []string, e analysis.BrowseEntry, depth int) bool {
	key := fmt.Sprintf("%s@%d", e.Path, depth)
	f.mu.Lock()
	v, ok := f.holds[key]
	f.mu.Unlock()
	if ok {
		return v
	}
	v = f.is(e) || f.within(path, e, depth)
	f.mu.Lock()
	f.holds[key] = v
	f.mu.Unlock()
	return v
}

func (f *filtered) is(e analysis.BrowseEntry) bool {
	named := f.match == nil || f.match.MatchString(e.Path)
	if e.Dir { // it has no content: it counts by its name, or by what is in it
		return f.match != nil && named
	}
	if !named || f.grep == nil {
		return named
	}
	data, _, err := analysis.ReadEntry(e, grepMaxFile)
	return err == nil && f.grep.Match(data)
}

func (f *filtered) within(path []string, e analysis.BrowseEntry, depth int) bool {
	if !e.Dir {
		if !e.Container && !e.Openable || depth <= 0 {
			return false
		}
		depth-- // a directory does not spend a level
	}
	sub := append(slices.Clone(path), e.Name)
	l, err := f.list(sub)
	return err == nil && slices.ContainsFunc(l.Entries, func(c analysis.BrowseEntry) bool { return f.keep(sub, c, depth) })
}

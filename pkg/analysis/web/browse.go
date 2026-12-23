package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/alecthomas/chroma/v2"
	chtml "github.com/alecthomas/chroma/v2/formatters/html"
	"github.com/alecthomas/chroma/v2/lexers"
	"github.com/alecthomas/chroma/v2/styles"

	"github.com/W-Floyd/go-unbrick/pkg/analysis"
)

// ReconFunc reports on one entry in text: what the host knows how to say about a
// file (go-unbrick's recon). It may take long; the handler runs them one at a
// time in the background and the page shows each as it lands.
type ReconFunc func(e analysis.BrowseEntry) (string, error)

// BrowseOptions tunes BrowseHandler.
type BrowseOptions struct {
	Title string
	// PreviewCap is the bytes of a file read to preview it as text (default
	// analysis.PreviewCap, 256 KiB). ImageCap bounds an image served inline (default
	// 32 MiB).
	PreviewCap int64
	ImageCap   int64
	// AllowDownload decides whether a request may fetch an entry's whole content
	// (GET /api/raw?download=1). Nil allows it. Inline images are always capped.
	AllowDownload func(*http.Request) bool
	// Recon, when set, adds a report to the preview of every file, run in the
	// background.
	Recon ReconFunc
	// OnRead, when set, is told the sha256, md5, sha1 and size of an entry's whole content the moment a download
	// (GET /api/raw?download=1) has read all of it: the handler has to read it anyway, so a host that
	// keeps its own content-hash cache can save the bytes it was going to compute itself. Not called for
	// the capped inline preview of an image, which never reads the whole entry.
	OnRead func(e analysis.BrowseEntry, sha256, md5, sha1 string, size int64)
	// Redact is applied to the errors the handler sends (see Options.Redact).
	Redact func(string) string
	// ReconFull, when set, adds a "download" button to an entry: its report is made again by
	// this, which fetches in full what the entry needs more of than ranges give.
	ReconFull ReconFunc
	// StaticURL is where the host has mounted StaticHandler (see Options.StaticURL).
	StaticURL string
}

func (o BrowseOptions) withDefaults() BrowseOptions {
	if o.PreviewCap <= 0 {
		o.PreviewCap = analysis.PreviewCap
	}
	if o.ImageCap <= 0 {
		o.ImageCap = 32 << 20
	}
	return o
}

func (o BrowseOptions) redact(m string) string {
	if o.Redact != nil {
		return o.Redact(m)
	}
	return m
}

func (o BrowseOptions) fail(w http.ResponseWriter, code int, err error) {
	http.Error(w, o.redact(err.Error()), code)
}

// BrowseHandler serves a Browser, or another source, to a browser: the same levels,
// previews and reports the terminal browser shows, as a JSON API and an embedded
// Alpine.js page. Mount it anywhere; it uses relative URLs.
func BrowseHandler(src BrowseSource, opts BrowseOptions) http.Handler {
	opts = opts.withDefaults()
	s := &browseServer{src: src, opts: opts, jobs: map[string]*reconJob{}}
	if opts.Recon != nil {
		s.queue = make(chan *reconJob, 1024)
		go s.worker()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/info", s.info)
	mux.HandleFunc("/api/level", s.level)
	mux.HandleFunc("/api/progress", progressHandler(opts.redact))
	mux.HandleFunc("/api/preview", s.preview)
	mux.HandleFunc("/api/raw", s.raw)
	mux.HandleFunc("/api/fulldownload", s.fullDownload)
	mux.Handle("/", pageHandler("browse.html", opts.StaticURL))
	return mux
}

type browseServer struct {
	src  BrowseSource
	opts BrowseOptions

	mu    sync.Mutex
	jobs  map[string]*reconJob
	queue chan *reconJob

	filterMu  sync.Mutex
	cur       BrowseSource // src under curFilter; nil before the first request
	curFilter string       // the match/grep pair currently applied, so an unchanged request skips re-opening
}

type reconJob struct {
	entry analysis.BrowseEntry
	full  bool // made by opts.ReconFull
	done  bool
	text  string
	err   string
}

func (s *browseServer) fail(w http.ResponseWriter, code int, err error) { s.opts.fail(w, code, err) }

func (s *browseServer) info(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, struct {
		Title           string `json:"title"`
		Recon           bool   `json:"recon"`
		CanFullDownload bool   `json:"canFullDownload"`
	}{s.opts.Title, s.opts.Recon != nil, s.opts.ReconFull != nil})
}

// fullDownload queues the named entry's report again, to run with full download
// (POST, the entry named as for /api/preview).
func (s *browseServer) fullDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.opts.ReconFull == nil {
		s.fail(w, http.StatusMethodNotAllowed, errors.New("not available"))
		return
	}
	_, e, err := s.locate(r)
	if err != nil || e.Dir {
		s.fail(w, http.StatusNotFound, errors.New("no such file"))
		return
	}
	k := e.Key()
	s.mu.Lock()
	defer s.mu.Unlock()
	if j, ok := s.jobs[k]; ok && !j.done {
		s.fail(w, http.StatusConflict, errors.New("already running"))
		return
	}
	j := &reconJob{entry: e, full: true}
	select {
	case s.queue <- j:
		s.jobs[k] = j
	default:
		s.fail(w, http.StatusServiceUnavailable, errors.New("queue full"))
		return
	}
	writeJSON(w, struct{}{})
}

// locate is the level and entry a request names, in analysis.Location's form.
func (s *browseServer) locate(r *http.Request) (*analysis.BrowseLevel, analysis.BrowseEntry, error) {
	loc := analysis.ParseLocation(r.URL.RawQuery)
	src, err := s.source(loc.Match, loc.Grep)
	if err != nil {
		return nil, analysis.BrowseEntry{}, err
	}
	l, err := src.LevelAt(loc.Path)
	if err != nil {
		return nil, analysis.BrowseEntry{}, err
	}
	name := loc.Entry
	if name == "" {
		name = r.URL.Query().Get("name")
	}
	if name == "" {
		return l, analysis.BrowseEntry{}, nil
	}
	e, ok := l.Find(name)
	if !ok {
		return l, e, analysis.ErrNoSuchEntry
	}
	return l, e, nil
}

// level lists a level. With preview=1 the answer also has, as "preview", what
// api/preview gives for the entry named or, if none is or it is not there, the first. The
// listing is sent before that is made, as the JSON's first line; "preview" is null if the
// level is empty, or if the listing could not be sent ahead.
func (s *browseServer) level(w http.ResponseWriter, r *http.Request) {
	withPreview := r.URL.Query().Get("preview") == "1"
	l, e, err := s.locate(r)
	if withPreview && l != nil && errors.Is(err, analysis.ErrNoSuchEntry) {
		err = nil
	}
	if err != nil {
		s.fail(w, http.StatusNotFound, err)
		return
	}
	es := l.Entries
	if es == nil {
		es = []analysis.BrowseEntry{}
	}
	resp := struct {
		Title   string                 `json:"title"`
		Entries []analysis.BrowseEntry `json:"entries"`
	}{l.Title, es}
	if !withPreview {
		writeJSON(w, resp)
		return
	}
	listing, err := json.Marshal(resp)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx would hold the listing back
	w.Write(append(listing[:len(listing)-1], '\n'))
	preview := []byte("null")
	if len(es) > 0 && http.NewResponseController(w).Flush() == nil {
		if e.Name == "" {
			e = es[0]
		}
		if b, err := json.Marshal(s.previewOf(e, r)); err == nil {
			preview = b
		}
	}
	fmt.Fprintf(w, ",\"preview\":%s}\n", preview)
}

func (s *browseServer) preview(w http.ResponseWriter, r *http.Request) {
	_, e, err := s.locate(r)
	if err != nil {
		s.fail(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, s.previewOf(e, r))
}

// previewOf is the preview of e in the form r asks for, with its report.
func (s *browseServer) previewOf(e analysis.BrowseEntry, r *http.Request) Preview {
	p := buildPreview(e, r.URL.Query().Get("raw") == "1", s.opts.PreviewCap, s.opts.ImageCap, s.opts.redact)
	if !e.Dir && s.opts.Recon != nil {
		p.Recon = s.recon(e)
	}
	return p
}

// recon is the report for an entry: queued on first ask, then answered with its
// state until it lands.
func (s *browseServer) recon(e analysis.BrowseEntry) *ReconState {
	k := e.Key()
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[k]
	if !ok {
		j = &reconJob{entry: e}
		s.jobs[k] = j
		select {
		case s.queue <- j:
		default:
			delete(s.jobs, k) // the queue is full: ask again later
			return &ReconState{State: "running"}
		}
	}
	switch {
	case !j.done:
		return &ReconState{State: "running"}
	case j.err != "":
		return &ReconState{State: "failed", Err: s.opts.redact(j.err), Text: j.text}
	}
	return &ReconState{State: "done", Text: j.text}
}

// worker runs the reports one at a time: recon spools members to disk and the
// disks underneath are not safe for more.
func (s *browseServer) worker() {
	for j := range s.queue {
		recon := s.opts.Recon
		if j.full {
			recon = s.opts.ReconFull
		}
		text, err := recon(j.entry)
		s.mu.Lock()
		j.text, j.done = text, true
		if err != nil {
			j.err = err.Error()
		}
		s.mu.Unlock()
	}
}

// raw streams an entry: an image inline (capped), or any file as a download if
// the caller may.
func (s *browseServer) raw(w http.ResponseWriter, r *http.Request) {
	_, e, err := s.locate(r)
	if err != nil {
		s.fail(w, http.StatusNotFound, err)
		return
	}
	serveRaw(w, r, e, s.opts.ImageCap, s.opts.AllowDownload, s.opts.OnRead, s.fail)
}

// ---- syntax highlighting ----

var htmlFormatter = chtml.New(chtml.WithClasses(true), chtml.PreventSurroundingPre(true))

// highlightHTML is content as HTML, tokens in classes (styled by /chroma.css),
// matched to a lexer by name first and then by the content.
func highlightHTML(name string, content []byte) string {
	lexer := lexers.Match(name)
	if lexer == nil {
		lexer = lexers.Analyse(string(content))
	}
	if lexer == nil {
		lexer = lexers.Fallback
	}
	it, err := chroma.Coalesce(lexer).Tokenise(nil, string(content))
	if err != nil {
		return ""
	}
	var buf bytes.Buffer
	if err := htmlFormatter.Format(&buf, styles.Fallback, it); err != nil {
		return ""
	}
	return buf.String()
}

// chromaCSS is the token classes' colours, a light style and a dark one chosen by
// the page's colour scheme.
func chromaCSS() []byte {
	var light, dark bytes.Buffer
	htmlFormatter.WriteCSS(&light, styles.Get("github"))
	htmlFormatter.WriteCSS(&dark, styles.Get("github-dark"))
	return fmt.Appendf(nil, "%s\n@media (prefers-color-scheme: dark) {\n%s\n}\n", light.String(), dark.String())
}

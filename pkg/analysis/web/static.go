package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"
)

// staticFile is one of the pages' files and the hash of its content.
type staticFile struct {
	body []byte
	hash string
}

func newStaticFile(b []byte) staticFile {
	sum := sha256.Sum256(b)
	return staticFile{b, hex.EncodeToString(sum[:8])}
}

// staticFiles are chroma.css and the embedded files but for the pages, by name.
var staticFiles = sync.OnceValue(func() map[string]staticFile {
	files := map[string]staticFile{"chroma.css": newStaticFile(chromaCSS())}
	names, _ := fs.Glob(assets, "static/*")
	for _, p := range names {
		if b, err := assets.ReadFile(p); err == nil && !strings.HasSuffix(p, ".html") {
			files[strings.TrimPrefix(p, "static/")] = newStaticFile(b)
		}
	}
	return files
})

// newPage is an embedded page that names the static files, under base, with their hashes
// (style.css?v=…), so a browser can keep them for good.
func newPage(name, base string) staticFile {
	if base != "" {
		base = html.EscapeString(strings.TrimSuffix(base, "/") + "/")
	}
	b, _ := assets.ReadFile("static/" + name)
	for name, f := range staticFiles() {
		b = bytes.ReplaceAll(b, []byte(`"`+name+`"`), []byte(`"`+base+name+`?v=`+f.hash+`"`))
	}
	return newStaticFile(b)
}

// StaticHandler serves the pages' scripts and styles, for a host with many handlers to
// mount once and name in their StaticURL: a browser then fetches them once for all.
func StaticHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		f, ok := staticFiles()[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		serveStatic(w, r, name, f)
	})
}

// pageHandler serves the page called name at the root, and the static files.
func pageHandler(name, staticURL string) http.Handler {
	page, files := newPage(name, staticURL), StaticHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := strings.TrimPrefix(r.URL.Path, "/"); p == "" || p == name {
			serveStatic(w, r, name, page)
			return
		}
		files.ServeHTTP(w, r)
	})
}

func serveStatic(w http.ResponseWriter, r *http.Request, name string, f staticFile) {
	h := w.Header()
	h.Set("ETag", `"`+f.hash+`"`)
	if r.URL.Query().Get("v") == f.hash {
		// Over what the host set for the rest of the page.
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
	} else if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(f.body))
}

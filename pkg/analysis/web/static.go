package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

// staticFiles are the embedded files and chroma.css, by name. A page names the others
// with their hashes (style.css?v=…), so a browser can keep them for good.
var staticFiles = sync.OnceValue(func() map[string]staticFile {
	files := map[string]staticFile{"chroma.css": newStaticFile(chromaCSS())}
	var pages []string
	names, _ := fs.Glob(assets, "static/*")
	for _, p := range names {
		b, err := assets.ReadFile(p)
		if err != nil {
			continue
		}
		name := strings.TrimPrefix(p, "static/")
		files[name] = newStaticFile(b)
		if strings.HasSuffix(name, ".html") {
			pages = append(pages, name)
		}
	}
	for _, page := range pages {
		b := files[page].body
		for name, f := range files {
			if !strings.HasSuffix(name, ".html") {
				b = bytes.ReplaceAll(b, []byte(`"`+name+`"`), []byte(`"`+name+`?v=`+f.hash+`"`))
			}
		}
		files[page] = newStaticFile(b)
	}
	return files
})

// serveStatic serves staticFiles, index at the root.
func serveStatic(index string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = index
		}
		f, ok := staticFiles()[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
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
}

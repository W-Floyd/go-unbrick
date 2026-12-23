package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/W-Floyd/go-unbrick/pkg/analysis"
)

// How many requests the page makes for what a visitor does.
func TestBrowsePageRequests(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node to run the page's script")
	}
	dir := t.TempDir()
	write(t, dir, "a.txt", []byte("first\n"))
	write(t, dir, "bad.zip", []byte("PK\x03\x04 and no more"))
	write(t, dir, "sub/inner.txt", []byte("inner\n"))
	write(t, dir, "pkg.tar", mkTar(time.Unix(1_700_000_000, 0), "m.txt", "member text"))
	b, err := analysis.NewBrowser(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(BrowseHandler(b, BrowseOptions{}))
	defer srv.Close()
	cmd := exec.Command(node, "testdata/browse_page.js", srv.URL, "static/shared.js", "static/browse.js")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	type step struct {
		Asked, Path, Entries  []string
		Sel, Kind, Text, Note string
	}
	var got map[string]step
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		asked     []string // a level with preview=1 is the level and the preview
		sel, text string
	}{
		"load":               {[]string{"level?preview=1", "info"}, "a.txt", "first\n"},
		"open a directory":   {[]string{"level?p=sub&preview=1"}, "inner.txt", "inner\n"},
		"up":                 {nil, "sub", ""},
		"open it again":      {[]string{"preview?p=sub&name=inner.txt"}, "inner.txt", "inner\n"},
		"to the top":         {nil, "sub", ""},
		"open a container":   {[]string{"level?p=pkg.tar&preview=1"}, "m.txt", "member text"},
		"up from it":         {[]string{"preview?name=pkg.tar"}, "pkg.tar", ""},
		"open what does not": {[]string{"level?p=bad.zip&preview=1", "preview?name=bad.zip"}, "bad.zip", ""},
		"and again":          {[]string{"level?p=bad.zip&preview=1", "preview?name=bad.zip"}, "bad.zip", ""},
		"filter":             {[]string{"level?match=inner&preview=1&name=bad.zip"}, "sub", ""},
	} {
		s, ok := got[name]
		if !ok || !slices.Equal(s.Asked, want.asked) || s.Sel != want.sel || s.Text != want.text {
			t.Errorf("%s: %+v\nwant %+v", name, s, want)
		}
	}
	if s := got["open what does not"]; s.Note == "" || len(s.Path) != 0 {
		t.Errorf("a file with nothing inside: %+v", s)
	}
}

// Alpine calls a component's init itself.
func TestPagesStartOnce(t *testing.T) {
	for _, name := range []string{"index.html", "browse.html"} {
		if b := newPage(name, "").body; !bytes.Contains(b, []byte("x-data")) || bytes.Contains(b, []byte("x-init")) {
			t.Errorf("%s has no x-data, or an x-init", name)
		}
	}
}

func TestStaticFilesAreKept(t *testing.T) {
	const forever = "private, max-age=31536000, immutable"
	run := serve(t)
	browse := browseServe(t, BrowseOptions{})
	inner := browse.Config.Handler
	hosted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		inner.ServeHTTP(w, r)
	}))
	defer hosted.Close()
	get := func(url, etag string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("If-None-Match", etag)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	src := memory{files: map[string]string{"a.txt": "a"}}
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static", StaticHandler()))
	mux.Handle("/browse/a/", http.StripPrefix("/browse/a", BrowseHandler(src, BrowseOptions{StaticURL: "/static"})))
	mux.Handle("/browse/b/", http.StripPrefix("/browse/b", BrowseHandler(src, BrowseOptions{StaticURL: "../../static/"})))
	mux.Handle("/diff/", http.StripPrefix("/diff", Handler(analysis.Start(analysis.Config{A: t.TempDir(), B: t.TempDir()}), Options{StaticURL: "/static"})))
	many := httptest.NewServer(mux)
	defer many.Close()
	for _, c := range []struct{ name, url, files, unversioned string }{
		{"diff", run.URL, run.URL, "no-cache"},
		{"browse", browse.URL, browse.URL, "no-cache"},
		{"browse, in a host that says no-store", hosted.URL, hosted.URL, "no-store"},
		{"browse, shared files", many.URL + "/browse/a", many.URL + "/static", "no-cache"},
		{"browse, shared files by a relative URL", many.URL + "/browse/b", many.URL + "/static", "no-cache"},
		{"diff, shared files", many.URL + "/diff", many.URL + "/static", "no-cache"},
	} {
		resp, page := get(c.url+"/", "")
		if cc := resp.Header.Get("Cache-Control"); cc != c.unversioned {
			t.Errorf("%s: the page is %q", c.name, cc)
		}
		refs := regexp.MustCompile(`(?:href|src)="([^"#]+\.(?:css|js)[^"]*)"`).FindAllStringSubmatch(page, -1)
		if len(refs) != 5 {
			t.Fatalf("%s: %d files in the page: %q", c.name, len(refs), refs)
		}
		for _, ref := range refs {
			at, err := resp.Request.URL.Parse(ref[1])
			if err != nil {
				t.Fatal(err)
			}
			name, _, versioned := strings.Cut(at.String(), "?v=")
			if path.Dir(at.Path) != path.Dir(strings.TrimPrefix(c.files, "http://"+at.Host)+"/x") {
				t.Errorf("%s: %s is not under %s", c.name, at, c.files)
			}
			resp, body := get(at.String(), "")
			etag := resp.Header.Get("ETag")
			if !versioned || resp.StatusCode != 200 || body == "" || resp.Header.Get("Cache-Control") != forever || etag == "" {
				t.Errorf("%s: %s: %s %v", c.name, ref[1], resp.Status, resp.Header)
			}
			if resp, _ := get(at.String(), etag); resp.StatusCode != http.StatusNotModified {
				t.Errorf("%s: %s again: %s", c.name, name, resp.Status)
			}
			for _, old := range []string{name, name + "?v=0123"} {
				if resp, _ := get(old, ""); resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != c.unversioned {
					t.Errorf("%s: %s: %s %q", c.name, old, resp.Status, resp.Header.Get("Cache-Control"))
				}
			}
		}
	}
	if resp, _ := get(browse.URL+"/api/level?preview=1", ""); resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("api/level: %v", resp.Header)
	}
}

// memory is a BrowseSource of files by full name; one ending in ".box" is a container.
type memory struct {
	files map[string]string
	wait  chan struct{} // if not nil, reading a file waits for it
}

func (m memory) LevelAt(path []string) (*analysis.BrowseLevel, error) {
	prefix := strings.Join(append(slices.Clone(path), ""), "/")
	l := &analysis.BrowseLevel{Title: "level"}
	seen := map[string]bool{}
	for name, body := range m.files {
		rest, ok := strings.CutPrefix(name, prefix)
		seg, _, deeper := strings.Cut(rest, "/")
		if !ok || seen[seg] {
			continue
		}
		seen[seg] = true
		if deeper {
			box := strings.HasSuffix(seg, ".box")
			l.Entries = append(l.Entries, analysis.BrowseEntry{Name: seg, Size: -1, Dir: !box, Container: box, Openable: true})
			continue
		}
		e, err := analysis.FileEntry(seg, int64(len(body)), strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		if open := e.Content; m.wait != nil {
			e.Content = func() (io.ReaderAt, error) { <-m.wait; return open() }
		}
		l.Entries = append(l.Entries, e)
	}
	if len(l.Entries) == 0 {
		return nil, analysis.ErrNoSuchEntry
	}
	slices.SortFunc(l.Entries, func(a, b analysis.BrowseEntry) int { return strings.Compare(a.Name, b.Name) })
	return l, nil
}

var _ BrowseSource = (*analysis.Browser)(nil)

func TestBrowseOwnSource(t *testing.T) {
	srv := httptest.NewServer(BrowseHandler(memory{files: map[string]string{
		"a.txt":             "alpha\n",
		"dir/b.txt":         "beta\n",
		"dir/in.box/c.txt":  "needle\n",
		"dir/in.box/d.json": `{"d":1}`,
		"pic.png":           string(png1x1),
	}}, BrowseOptions{}))
	defer srv.Close()
	for _, c := range []struct {
		query, want string // names, then the preview's kind and text
	}{
		{"", "a.txt dir pic.png | text alpha\n"},
		{"name=pic.png", "a.txt dir pic.png | image "},
		{"name=gone", "a.txt dir pic.png | text alpha\n"},
		{"p=dir", "b.txt in.box | text beta\n"},
		{"p=dir&p=in.box&name=d.json&raw=1", "c.txt d.json | text {\"d\":1}"},
		{"match=box/c", "dir | dir "},
		{"grep=needle", "dir | dir "},
		{"grep=needle&p=dir", "in.box | binary "},
		{"grep=needle&p=dir&p=in.box", "c.txt | text needle\n"},
		{"grep=needle&match=json", " | "},
		{"", "a.txt dir pic.png | text alpha\n"}, // the filter is gone
	} {
		var lv struct {
			Entries []analysis.BrowseEntry
			Preview *Preview
		}
		getJSON(t, srv, "/api/level?preview=1&"+c.query, &lv)
		var names []string
		for _, e := range lv.Entries {
			names = append(names, e.Name)
		}
		got := strings.Join(names, " ") + " | "
		if lv.Preview != nil {
			got += lv.Preview.Kind + " " + lv.Preview.Text
		}
		if got != c.want {
			t.Errorf("%q: %q, want %q", c.query, got, c.want)
		}
	}
	resp, err := http.Get(srv.URL + "/api/raw?p=dir&name=b.txt&download=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "beta\n" {
		t.Errorf("download: %s %q", resp.Status, b)
	}
	if r, _ := http.Get(srv.URL + "/api/level?p=nope&preview=1"); r.StatusCode != 404 {
		t.Errorf("a level that is not there: %s", r.Status)
	}
	if r, _ := http.Get(srv.URL + "/api/level?match=("); r.StatusCode != 404 {
		t.Errorf("a bad filter: %s", r.Status)
	}
}

// noFlush is a host's ResponseWriter that cannot send a part of an answer ahead.
type noFlush struct{ http.ResponseWriter }

func TestLevelDoesNotWaitForItsPreview(t *testing.T) {
	src := memory{map[string]string{"slow.txt": "at last\n"}, make(chan struct{})}
	h := BrowseHandler(src, BrowseOptions{})
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/level?preview=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got bytes.Buffer
	for !bytes.ContainsRune(got.Bytes(), '\n') { // the preview is not to be had yet
		if _, err := io.CopyN(&got, resp.Body, 1); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(got.String(), "slow.txt") {
		t.Errorf("first line: %s", got.String())
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(noFlush{rec}, httptest.NewRequest("GET", "/api/level?preview=1", nil))
	if b := rec.Body.String(); !strings.HasSuffix(b, "\n,\"preview\":null}\n") || !json.Valid([]byte(b)) {
		t.Errorf("a host that cannot flush: %s", b)
	}
	close(src.wait)
	io.Copy(&got, resp.Body)
	var lv struct{ Preview Preview }
	if err := json.Unmarshal(got.Bytes(), &lv); err != nil || lv.Preview.Text != "at last\n" {
		t.Errorf("whole: %v, %s", err, got.String())
	}
}

type brokenReader struct{}

func (brokenReader) ReadAt([]byte, int64) (int, error) { return 0, errors.New("broken at /srv/x") }

func TestPreviewAndServeFile(t *testing.T) {
	read := 0
	opts := BrowseOptions{
		Redact: func(s string) string { return strings.ReplaceAll(s, "/srv/", "") },
		OnRead: func(_ analysis.BrowseEntry, _, _, _ string, size int64) { read += int(size) },
	}
	for _, c := range []struct {
		name, kind, text string
		size             int64
		at               io.ReaderAt
		inline, download int
	}{
		{"n.txt", "text", "hello", 5, strings.NewReader("hello, and what is past its size"), 400, 200},
		{"empty.bin", "binary", "", 0, strings.NewReader(""), 400, 200},
		{"p.png", "image", "", int64(len(png1x1)), bytes.NewReader(png1x1), 200, 200},
		{"short.txt", "binary", "", 50, strings.NewReader("hello"), 500, 500},
		{"bad.txt", "binary", "", 5, brokenReader{}, 500, 500},
	} {
		p := PreviewFile(c.name, c.size, c.at, false, opts)
		if p.Kind != c.kind || p.Text != c.text || p.Entry.Name != c.name || p.Entry.Size != c.size || (p.Err != "") != (c.inline == 500) || strings.Contains(p.Err, "/srv/") {
			t.Errorf("%s: %+v", c.name, p)
		}
		for query, code := range map[string]int{"": c.inline, "?download=1": c.download} {
			rec := httptest.NewRecorder()
			read = 0
			ServeFile(rec, httptest.NewRequest("GET", "/x"+query, nil), c.name, c.size, c.at, opts)
			if rec.Code != code || code == 200 && int64(rec.Body.Len()) != c.size || strings.Contains(rec.Body.String(), "/srv/") {
				t.Errorf("%s%s: %d, %d bytes", c.name, query, rec.Code, rec.Body.Len())
			}
			if query != "" && code == 200 && int64(read) != c.size {
				t.Errorf("%s: OnRead told of %d bytes", c.name, read)
			}
		}
	}
}

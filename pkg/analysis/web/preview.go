package web

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"

	"github.com/W-Floyd/go-unbrick/pkg/analysis"
)

// What both pages show of one file on its own: the browse page for any entry, the
// diff page for a file present on one side only. Same preview, same raw route.

// PreviewFile is the preview the browse page shows of a file that is size bytes of at. raw
// leaves text it could reformat as it is. Of opts it uses PreviewCap, ImageCap and Redact.
func PreviewFile(name string, size int64, at io.ReaderAt, raw bool, opts BrowseOptions) Preview {
	opts = opts.withDefaults()
	e, err := analysis.FileEntry(name, size, at)
	if err != nil {
		return Preview{Entry: analysis.BrowseEntry{Name: name, Size: size}, Kind: "binary", Err: opts.redact(err.Error())}
	}
	return buildPreview(e, raw, opts.PreviewCap, opts.ImageCap, opts.redact)
}

// ServeFile answers r as the browse page's api/raw does, with a file that is size bytes of
// at: an image or PDF inline, or with download=1 any file. Of opts it uses ImageCap,
// AllowDownload, OnRead and Redact.
func ServeFile(w http.ResponseWriter, r *http.Request, name string, size int64, at io.ReaderAt, opts BrowseOptions) {
	opts = opts.withDefaults()
	e, err := analysis.FileEntry(name, size, at)
	if err != nil {
		opts.fail(w, http.StatusInternalServerError, err)
		return
	}
	serveRaw(w, r, e, opts.ImageCap, opts.AllowDownload, opts.OnRead, opts.fail)
}

// Preview is what to show for an entry.
type Preview struct {
	Entry     analysis.BrowseEntry     `json:"entry"`
	Kind      string                   `json:"kind"` // text, image, pdf, binary, dir
	Text      string                   `json:"text,omitempty"`
	HTML      string                   `json:"html,omitempty"` // Text, syntax-highlighted
	CanPretty bool                     `json:"canPretty"`      // the text can be shown reformatted
	Pretty    bool                     `json:"pretty"`         // ... and is
	Truncated bool                     `json:"truncated"`
	Strings   []string                 `json:"strings,omitempty"`  // for a binary: the printable strings in its start
	Entropy   *analysis.EntropyProfile `json:"entropy,omitempty"`  // for a binary: how random its start looks
	ByteHist  []int                    `json:"byteHist,omitempty"` // ... and its byte-value histogram
	Err       string                   `json:"err,omitempty"`
	Recon     *ReconState              `json:"recon,omitempty"`
}

// ReconState is how far an entry's report (BrowseOptions.Recon) has got.
type ReconState struct {
	State string `json:"state"` // running, done, failed
	Text  string `json:"text,omitempty"`
	Err   string `json:"err,omitempty"`
}

// maxPreviewStrings bounds the strings listed for a binary.
const maxPreviewStrings = 200

// isPDF is a PDF small enough to serve inline (inlineCap, as for an image): a viewer
// shows it whole or not at all, so one cut short at the cap is no use.
func isPDF(e analysis.BrowseEntry, head []byte, inlineCap int64) bool {
	return bytes.HasPrefix(head, []byte("%PDF-")) && e.Size >= 0 && e.Size <= inlineCap
}

// buildPreview reads and classifies an entry for display: its text, highlighted
// (reformatted too, if it can be and raw is not asked for), an image or PDF to fetch
// from the raw route, or what it is.
func buildPreview(e analysis.BrowseEntry, raw bool, previewCap, inlineCap int64, redact func(string) string) Preview {
	resp := Preview{Entry: e, Kind: "binary"}
	switch {
	case e.Dir:
		resp.Kind = "dir"
	case e.Image:
		resp.Kind = "image"
	case e.Text:
		resp.Kind = "text"
		data, trunc, err := analysis.ReadEntry(e, previewCap)
		if err != nil {
			resp.Err = redact(err.Error())
			break
		}
		// A PDF can be all text; its viewer shows it better.
		if isPDF(e, data, inlineCap) {
			resp.Kind = "pdf"
			break
		}
		resp.Truncated = trunc
		show := data
		if pretty, ok := analysis.PrettyPrint(e.Name, data); ok {
			resp.CanPretty = true
			if !raw {
				show, resp.Pretty = pretty, true
			}
		}
		resp.Text = string(show)
		resp.HTML = highlightHTML(e.Name, show)
	}
	if resp.Kind == "binary" && e.HasContent() {
		if data, trunc, err := analysis.ReadEntry(e, previewCap); err == nil && isPDF(e, data, inlineCap) {
			resp.Kind = "pdf"
		} else if err == nil {
			resp.Truncated = trunc
			if len(data) >= 1024 {
				p := analysis.Entropy(data)
				resp.Entropy = &p
				resp.ByteHist = analysis.ByteHistogram(data)
			}
			for i, s := range analysis.Strings(data, 6) {
				if i >= maxPreviewStrings {
					break
				}
				resp.Strings = append(resp.Strings, s)
			}
		}
	}
	return resp
}

// serveRaw streams an entry: an image inline (capped), a PDF inline (if under the
// cap), or any file as a download if the caller may.
func serveRaw(w http.ResponseWriter, r *http.Request, e analysis.BrowseEntry, imageCap int64, allowDownload func(*http.Request) bool, onRead func(e analysis.BrowseEntry, sha256, md5, sha1 string, size int64), fail func(http.ResponseWriter, int, error)) {
	if !e.HasContent() {
		fail(w, http.StatusBadRequest, errors.New("nothing to read"))
		return
	}
	download := r.URL.Query().Get("download") == "1"
	if download && allowDownload != nil && !allowDownload(r) {
		fail(w, http.StatusForbidden, errors.New("downloads are not allowed"))
		return
	}
	rc, err := analysis.OpenEntryReader(e)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	defer rc.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(rc, head)
	head = head[:n]
	if !download && !e.Image && !isPDF(e, head, imageCap) {
		fail(w, http.StatusBadRequest, errors.New("not an image or a PDF: use download=1"))
		return
	}
	var body io.Reader = io.MultiReader(bytes.NewReader(head), rc)
	if download {
		w.Header().Set("Content-Type", "application/octet-stream")
		name := strings.ReplaceAll(strings.TrimSuffix(e.Name, "/"), `"`, "")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
		if e.Size >= 0 {
			w.Header().Set("Content-Length", fmt.Sprint(e.Size))
		}
	} else {
		w.Header().Set("Content-Type", http.DetectContentType(head))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		body = io.LimitReader(body, imageCap)
	}
	var hs, hm, h1 hash.Hash
	if download && onRead != nil {
		hs, hm, h1 = sha256.New(), md5.New(), sha1.New()
		body = io.TeeReader(body, io.MultiWriter(hs, hm, h1))
	}
	n2, err := io.Copy(w, body)
	if hs != nil && err == nil { // the whole entry has now been read, successfully
		onRead(e, hex.EncodeToString(hs.Sum(nil)), hex.EncodeToString(hm.Sum(nil)), hex.EncodeToString(h1.Sum(nil)), n2)
	}
}

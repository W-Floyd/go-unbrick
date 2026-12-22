// Package facts says what a firmware package is: its build, component versions,
// kernel, how locked down it is, and, for a source release, what the vendor changed.
// It is what `unbrick recon` learns from Hyundai, Kia, Genesis and Mobis head-unit
// packages, as a library: it returns data and prints nothing.
//
// It reads through a Package the caller provides, so it needs neither go-unbrick's
// readers nor a file on disk: a content-addressed store does as well. A caller with a
// file has pkg/carve.Package.
//
// The API is v0: it may change.
package facts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/W-Floyd/go-unbrick/internal/bootelf"
	"github.com/W-Floyd/go-unbrick/internal/bootimg"
	ifacts "github.com/W-Floyd/go-unbrick/internal/facts"
	"github.com/W-Floyd/go-unbrick/internal/headunit"
)

// Package is a firmware package and everything inside it.
//
// A name is slash-separated, with no slash at either end, and goes on into a file that
// is itself a container: "enc_system/enc_boot.img/boot.img/ramdisk/default.prop". A
// container's members have the names `unbrick ls` gives them; "" is the package itself.
// An encrypted file the caller can open is a container of one, named without its enc_.
type Package interface {
	// List is what is directly inside a directory or container. Its error is
	// fs.ErrNotExist (wrapped or not) if there is no such name, or it holds nothing
	// the caller can open.
	List(name string) ([]Member, error)
	// Open is a file's bytes and how many there are, with fs.ErrNotExist as for List.
	// If the reader is also an io.Closer, it is closed after use.
	Open(name string) (io.ReaderAt, int64, error)
}

// Member is a name in a directory or container.
type Member struct {
	Name string // its last segment alone
	Dir  bool   // a directory, not a file (a container is a file)
}

// Fact is one thing learned.
type Fact struct {
	Name   string `json:"name"`             // e.g. "software_version"
	Value  string `json:"value"`            // Found if Secret, without WithSecrets
	Source string `json:"source"`           // the file or files it was read from
	Secret bool   `json:"secret,omitempty"` // a key or IV
}

// Found is a secret fact's value in a report without secrets.
const Found = "found"

// Option changes what Learn does.
type Option func(*options)

type options struct{ secrets bool }

// WithSecrets has the report give the keys and IVs a package holds, in Facts and Lines.
func WithSecrets() Option { return func(o *options) { o.secrets = true } }

// Report is what a package says about itself.
type Report struct {
	Facts []Fact `json:"facts"` // by name
	// Lines is the facts as `unbrick recon` prints them, "Label: value"; one with
	// several items has them on lines of their own below it, indented.
	Lines []string `json:"lines"`
}

// maxRead is the most of one file read into memory: a joined modem image is the
// largest needed, at tens of MiB.
const maxRead = 512 << 20

// Learn reads pkg's facts. A package of no vendor it knows has none. A key or IV is
// only said to be there, unless WithSecrets is given.
//
// An error other than ctx's comes with a report: files that are there could not be
// read, and facts that need them are missing.
func Learn(ctx context.Context, pkg Package, opts ...Option) (*Report, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	r := &reader{ctx: ctx, pkg: pkg, configs: map[string][]byte{}}
	names := map[string]bool{}
	if err := r.walk("", names); err != nil {
		return nil, err
	}
	bag := ifacts.NewBag()
	headunit.Learn(headunit.Access{
		Names:    names,
		Read:     r.read,
		List:     r.list,
		Decrypts: func() bool { return true }, // what cannot be opened does not exist
	}, bag)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return report(bag, o.secrets), errors.Join(r.errs...)
}

func report(bag *ifacts.Bag, secrets bool) *Report {
	rep := &Report{}
	show := func(v string) string {
		if secrets {
			return v
		}
		return Found
	}
	for _, name := range bag.Names() {
		v, _ := bag.Best(name)
		f := Fact{Name: name, Value: bag.Show(name, v.Data), Source: v.Source, Secret: ifacts.IsSecret(name)}
		if f.Secret {
			f.Value = show(f.Value)
		}
		rep.Facts = append(rep.Facts, f)
	}
	if v, ok := ifacts.Get(bag, ifacts.SoftwareVersion); ok {
		rep.Lines = append(rep.Lines, "Build:  "+v)
	}
	rep.Lines = append(rep.Lines, headunit.Lines(bag, nil, show)...)
	return rep
}

// reader is a Package as headunit.Access, whose functions return no errors: they are
// kept in errs.
type reader struct {
	ctx     context.Context
	pkg     Package
	configs map[string][]byte // kernel configs, by name: asked for twice, and costly to find
	errs    []error
}

// walk adds the files under dir to names, not going into containers.
func (r *reader) walk(dir string, names map[string]bool) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	ms, err := r.pkg.List(dir)
	if err != nil {
		return fmt.Errorf("listing %q: %w", dir, err)
	}
	for _, m := range ms {
		name := path.Join(dir, m.Name)
		if !m.Dir {
			names[name] = true
		} else if err := r.walk(name, names); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) list(dir string) []string {
	if r.ctx.Err() != nil {
		return nil
	}
	ms, err := r.pkg.List(dir)
	if err != nil {
		r.failed(err)
		return nil
	}
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Name
	}
	return out
}

func (r *reader) read(name string) []byte {
	b, err := r.open(name)
	if err == nil {
		return b
	}
	r.failed(err)
	// go-unbrick's carver lists two files no container holds as such. A Package need not.
	if mdt, ok := strings.CutSuffix(name, ".joined"); ok {
		return r.join(mdt)
	}
	if kernel, ok := strings.CutSuffix(name, "/kernel/config"); ok {
		return r.config(kernel + "/kernel")
	}
	return nil
}

func (r *reader) open(name string) ([]byte, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	at, size, err := r.pkg.Open(name)
	if err != nil {
		return nil, err
	}
	if c, ok := at.(io.Closer); ok {
		defer c.Close()
	}
	if size < 0 || size > maxRead {
		return nil, fmt.Errorf("%s: %d bytes, not read into memory", name, size)
	}
	b := make([]byte, size)
	if n, err := at.ReadAt(b, 0); int64(n) < size {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}

// failed keeps err, unless it says a file is not there.
func (r *reader) failed(err error) {
	if !errors.Is(err, fs.ErrNotExist) && r.ctx.Err() == nil {
		r.errs = append(r.errs, err)
	}
}

// join is the ELF that mdt and its .bNN segments were split from.
func (r *reader) join(mdt string) []byte {
	head, err := r.open(mdt)
	if err != nil {
		r.failed(err)
		return nil
	}
	b, _, err := bootelf.JoinSplit(head, func(i int) []byte {
		seg, err := r.open(fmt.Sprintf("%s.b%02d", strings.TrimSuffix(mdt, path.Ext(mdt)), i))
		if err != nil {
			r.failed(err)
		}
		return seg
	})
	if err != nil {
		return nil
	}
	return b
}

// config is the .config that kernel, a zImage, embeds.
func (r *reader) config(kernel string) []byte {
	if cfg, ok := r.configs[kernel]; ok {
		return cfg
	}
	var cfg []byte
	if z, err := r.open(kernel); err != nil {
		r.failed(err)
	} else if plain, err := bootimg.ZImagePayload(z); err == nil {
		cfg, _ = bootimg.KernelConfig(plain)
	}
	r.configs[kernel] = cfg
	return cfg
}

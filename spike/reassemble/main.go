// Command reassemble is a spike: unbrick's carve trees served from a go-reassemble store.
//
//	reassemble live FILE        walk FILE with carve alone, hashing every leaf
//	reassemble add STORE FILE   decompose FILE into the store
//	reassemble warm STORE FILE  the same walk from the store, reading and hashing every leaf
//	reassemble ids STORE FILE   the same walk, taking stored leaves' hashes from their names
//	reassemble get STORE FILE   write FILE as the store rebuilds it
//
// live, warm and ids print the same lines when the store is faithful.
package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"runtime/pprof"
	"sort"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"

	"github.com/W-Floyd/go-unbrick/internal/carve"
	"github.com/W-Floyd/go-unbrick/internal/vendor"
)

func main() {
	start := time.Now()
	if p := os.Getenv("CPUPROFILE"); p != "" {
		if f, err := os.Create(p); err == nil {
			pprof.StartCPUProfile(f)
			defer pprof.StopCPUProfile()
		}
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%s %.3fs\n", os.Args[1], time.Since(start).Seconds())
}

func run(args []string) error {
	carve.Register(vendor.CarveExpanders()...)
	if len(args) == 2 && args[0] == "live" {
		n, err := carve.Open(args[1])
		if err != nil {
			return err
		}
		return print(n, nil)
	}
	if len(args) != 3 {
		return fmt.Errorf("usage: live FILE | add|warm|ids|get STORE FILE")
	}
	c, err := openCache(args[1])
	if err != nil {
		return err
	}
	defer c.Close()
	if args[0] == "add" {
		h, err := c.Add(context.Background(), args[2])
		fmt.Println(h)
		return err
	}
	if args[0] == "get" {
		h, err := c.st.Ref(ref(args[2]))
		if err != nil {
			return err
		}
		return c.a.Build(context.Background(), h, os.Stdout)
	}
	carve.Prepend(c.Expander())
	n, err := c.Root(args[2])
	if err != nil {
		return err
	}
	if args[0] == "ids" {
		return print(n, c.Hash)
	}
	return print(n, nil)
}

func print(root *carve.Node, known func(*carve.Node) (reassemble.Hash, bool)) error {
	for _, l := range leaves(root, known) {
		fmt.Println(l)
	}
	return nil
}

// leaves is each leaf's path and SHA-256, sorted.
func leaves(root *carve.Node, known func(*carve.Node) (reassemble.Hash, bool)) []string {
	var out []string
	var walk func(n *carve.Node, at string)
	walk = func(n *carve.Node, at string) {
		_, kids, err := n.Children()
		if err != nil {
			out = append(out, at+" error")
			fmt.Fprintln(os.Stderr, at, err)
		}
		if len(kids) > 0 {
			for _, k := range kids {
				walk(k, at+"/"+k.Name)
			}
			return
		}
		if known != nil {
			if h, ok := known(n); ok {
				out = append(out, fmt.Sprintf("%s %s", at, h))
				return
			}
		}
		rc, err := n.Reader()
		if err != nil {
			out = append(out, at+" unreadable")
			return
		}
		defer rc.Close()
		s := sha256.New()
		if _, err := io.Copy(s, rc); err != nil {
			out = append(out, at+" unreadable")
			return
		}
		out = append(out, fmt.Sprintf("%s %x", at, s.Sum(nil)))
	}
	walk(root, "")
	sort.Strings(out)
	return out
}

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Feed is one list of bad addresses, a file made by intel/update.py.
type Feed struct {
	Name, Severity, Source, Fetched string
}

// Intel finds the feed that lists an address.
type Intel struct {
	nets map[netip.Prefix]*Feed
	bits map[int]bool // prefix lengths in use, IPv6 counted from 1000
}

func newIntel() *Intel { return &Intel{nets: map[netip.Prefix]*Feed{}, bits: map[int]bool{}} }

// LoadIntel reads every *.txt file in dir. A missing folder means no feeds. The error names the files that
// cannot be used; the result holds all others.
func LoadIntel(dir string) (*Intel, error) {
	in := newIntel()
	if dir == "" {
		return in, nil
	}
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".txt") {
			continue
		}
		one := newIntel()
		if e := one.load(filepath.Join(dir, f.Name())); e != nil {
			err = errors.Join(err, e)
			continue
		}
		for p, feed := range one.nets {
			in.add(p, feed)
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		err = fmt.Errorf("%w: the sensor has no right to read files of other users; chmod -R a+rX the folder", err)
	}
	return in, err
}

// intelWatch loads the lists again when their files have changed, so that a new list needs no restart.
// It reads them in the background: a list has thousands of lines, and events do not wait.
type intelWatch struct {
	dir  string
	seen string // what the folder looked like when the lists were read
	last string // and at the last check
	next chan intelLoaded
	busy bool
}

type intelLoaded struct {
	intel *Intel
	seen  string
	err   error
}

func newIntelWatch(dir string) *intelWatch {
	seen := listsIn(dir)
	return &intelWatch{dir: dir, seen: seen, last: seen, next: make(chan intelLoaded, 1)}
}

// listsIn describes the lists by name, size, and the times of the last change to the text and to the rights.
func listsIn(dir string) string {
	var b strings.Builder
	files, _ := os.ReadDir(dir) // a missing folder holds no lists
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".txt") {
			continue
		}
		if i, err := os.Stat(filepath.Join(dir, f.Name())); err == nil {
			fmt.Fprintf(&b, "%s %d %d", f.Name(), i.Size(), i.ModTime().UnixNano())
			if s, ok := i.Sys().(*syscall.Stat_t); ok {
				fmt.Fprint(&b, " ", s.Ctim)
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// check returns new lists, if there are any. They are read when nothing has changed since the last check, because
// somebody may still be writing. A list with a mistake changes nothing: the old ones stay, and err says why.
func (w *intelWatch) check() (*Intel, error) {
	if w.dir == "" {
		return nil, nil
	}
	select {
	case l := <-w.next:
		w.busy, w.seen = false, l.seen
		return l.intel, l.err
	default:
	}
	seen := listsIn(w.dir)
	stable := seen == w.last
	if w.last = seen; !w.busy && stable && seen != w.seen {
		w.busy = true
		go func() {
			in, err := LoadIntel(w.dir)
			if err != nil {
				in = nil
			}
			w.next <- intelLoaded{in, seen, err}
		}()
	}
	return nil, nil
}

func (in *Intel) load(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	feed := &Feed{Name: strings.TrimSuffix(filepath.Base(file), ".txt"), Severity: "medium"}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if h, ok := strings.CutPrefix(line, "#"); ok {
			key, value, _ := strings.Cut(h, ":")
			value = strings.TrimSpace(value)
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "name":
				feed.Name = value
			case "severity":
				if value != "low" && value != "medium" && value != "high" {
					return fmt.Errorf("%s:%d: severity must be low, medium or high, not %q", file, n, value)
				}
				feed.Severity = value
			case "source":
				feed.Source = value
			case "fetched":
				feed.Fetched = value
			}
			continue
		}
		if line == "" {
			continue
		}
		p, err := parsePrefix(line)
		if err != nil {
			return fmt.Errorf("%s:%d: %w", file, n, err)
		}
		in.add(p, feed)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

// parsePrefix refuses entries that would make normal traffic look bad.
func parsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if a, err := netip.ParseAddr(s); err == nil {
		p = netip.PrefixFrom(a, a.BitLen())
	} else if p, err = netip.ParsePrefix(s); err != nil {
		return p, err
	}
	a := p.Addr()
	if a.Is4In6() && p.Bits() >= 96 { // connections are compared as IPv4
		a = a.Unmap()
		p = netip.PrefixFrom(a, p.Bits()-96)
	}
	if p.Bits() < 8 || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return p, fmt.Errorf("%s is too wide or not a public address", s)
	}
	return p.Masked(), nil
}

func bitsKey(a netip.Addr, bits int) int {
	if a.Is6() {
		return 1000 + bits
	}
	return bits
}

func (in *Intel) add(p netip.Prefix, f *Feed) {
	if old := in.nets[p]; old == nil || old.Severity != "high" {
		in.nets[p] = f
	}
	in.bits[bitsKey(p.Addr(), p.Bits())] = true
}

// Lookup returns the feed that lists the address; a high-severity feed wins.
func (in *Intel) Lookup(a netip.Addr) *Feed {
	var found *Feed
	for b := 8; b <= a.BitLen(); b++ {
		if !in.bits[bitsKey(a, b)] {
			continue
		}
		p, _ := a.Prefix(b)
		if f := in.nets[p]; f != nil && (found == nil || found.Severity != "high") {
			found = f
		}
	}
	return found
}

func (in *Intel) Len() int { return len(in.nets) }

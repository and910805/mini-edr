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

// LoadIntel reads every *.txt file in dir. A missing folder means no feeds.
func LoadIntel(dir string) (*Intel, error) {
	in := &Intel{nets: map[netip.Prefix]*Feed{}, bits: map[int]bool{}}
	if dir == "" {
		return in, nil
	}
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	for _, f := range files {
		if err == nil && strings.HasSuffix(f.Name(), ".txt") {
			err = in.load(filepath.Join(dir, f.Name()))
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w: the sensor has no right to read files of other users; chmod -R a+rX the folder", err)
	}
	return in, err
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

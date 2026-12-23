package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Exception describes a known false alarm. Every condition that is given must match
// the whole text; without a condition the rule is switched off.
type Exception struct {
	Rule    string    `yaml:"rule"`
	Why     string    `yaml:"why"`
	Chain   yaml.Node `yaml:"chain"` // nodes, to tell a condition that is missing from an empty one
	Command yaml.Node `yaml:"command"`
	Path    yaml.Node `yaml:"path"`
	Dest    yaml.Node `yaml:"dest"`

	chain, command, path, dest *regexp.Regexp
	lineage                    string // for exceptions of the user, see Allowed
}

// LoadExceptions reads a list of exceptions. An empty name means none.
func LoadExceptions(file string) ([]Exception, error) {
	if file == "" {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var list []Exception
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&list); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: only one list is read, remove the line with ---", file)
	}
	for i := range list {
		x := &list[i]
		if x.Rule == "" || x.Why == "" {
			return nil, fmt.Errorf("%s: entry %d needs both rule and why", file, i+1)
		}
		for _, f := range []struct {
			name string
			node *yaml.Node
			re   **regexp.Regexp
		}{{"chain", &x.Chain, &x.chain}, {"command", &x.Command, &x.command}, {"path", &x.Path, &x.path}, {"dest", &x.Dest, &x.dest}} {
			if f.node.IsZero() {
				continue
			}
			if f.node.Kind != yaml.ScalarNode || f.node.Tag == "!!null" || f.node.Value == "" {
				return nil, fmt.Errorf("%s: entry %d: %s is empty or no text; remove it to match everything", file, i+1, f.name)
			}
			if *f.re, err = regexp.Compile(`^(?:` + f.node.Value + `)$`); err != nil {
				return nil, fmt.Errorf("%s: entry %d: %w", file, i+1, err)
			}
		}
	}
	return list, nil
}

func (x *Exception) matches(a Alert, p *Proc, e Event) bool {
	if a.Rule != x.Rule {
		return false
	}
	if x.command != nil && (p.Truncated || !x.command.MatchString(strings.Join(p.CommandLine(), " "))) { // the rest could be anything
		return false
	}
	file := e.Path
	if a.Rule == "EDR-012" && e.Type == evRename { // about the file that got another name
		file = e.From
	}
	return (x.chain == nil || x.chain.MatchString(p.Chain())) && (x.lineage == "" || x.lineage == p.lineage()) &&
		(x.path == nil || x.path.MatchString(file)) &&
		(x.dest == nil || x.dest.MatchString(e.Dest.String()))
}

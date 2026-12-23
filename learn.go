package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Allowed is an alert that the user called a false alarm. It becomes an exception.
type Allowed struct {
	ID      int       `json:"exception"`
	Added   time.Time `json:"added"`
	Why     string    `json:"why"`
	Similar bool      `json:"similar"` // other arguments and, for files, others in the same folder with the same ending as well
	alertKind
}

// alertKind is what an alert has in common with the next one of its kind.
type alertKind struct {
	Rule    string `json:"rule"`
	Chain   string `json:"chain"` // see lineage
	Command string `json:"command,omitempty"`
	Cut     bool   `json:"cut,omitempty"` // the command line is longer
	Path    string `json:"path,omitempty"`
	Dest    string `json:"dest,omitempty"`
}

func kindOf(p *Proc, e Event, a Alert) alertKind {
	k := alertKind{Rule: a.Rule, Chain: p.lineage(), Command: strings.Join(p.CommandLine(), " "), Cut: p.Truncated, Path: e.Path}
	if a.Rule == "EDR-012" && e.Type == evRename { // as in Exception.matches
		k.Path = e.From
	}
	if e.Type == evConnect {
		k.Dest = e.Dest.String()
	}
	return k
}

func (a Allowed) exception() Exception {
	exact := func(s string) *regexp.Regexp { return regexp.MustCompile(`^` + regexp.QuoteMeta(s) + `$`) }
	x := Exception{Rule: a.Rule, Why: a.Why, lineage: a.Chain}
	if !a.Similar {
		x.command = exact(a.Command)
	}
	switch {
	case a.Path != "" && a.Similar:
		x.path = regexp.MustCompile(`^` + regexp.QuoteMeta(strings.TrimSuffix(path.Dir(a.Path), "/")) + `/[^/]*` + regexp.QuoteMeta(path.Ext(a.Path)) + `$`)
	case a.Path != "":
		x.path = exact(a.Path)
	}
	if a.Dest != "" {
		x.dest = exact(a.Dest)
	}
	return x
}

// Memory keeps the last alerts, to find out what the user means, and what was allowed.
type Memory struct {
	folder  string
	engine  *Engine
	number  uint64 // of the last alert
	reserve uint64 // numbers up to this one are not used again after a restart
	recent  []seenAlert
	Allowed []Allowed
	last    int
}

type seenAlert struct {
	id    uint64
	alert Alert
	p     *Proc
	kind  alertKind
}

const (
	maxRecent  = 2000
	maxAllowed = 1000  // each is compared with every alert
	reserved   = 10000 // numbers, each time
)

// add gives an alert its number.
func (m *Memory) add(p *Proc, e Event, a Alert) seenAlert {
	if m.number++; m.folder != "" && m.number > m.reserve {
		m.reserve = m.number + reserved
		if err := replaceFile(filepath.Join(m.folder, "numbers"), strconv.AppendUint(nil, m.reserve, 10)); err != nil {
			log.Printf("warning: numbers of alerts can come again after a restart: %v", err)
		}
	}
	s := seenAlert{m.number, a, p, kindOf(p, e, a)}
	if m.recent = append(m.recent, s); len(m.recent) > maxRecent {
		m.recent = slices.Clone(m.recent[maxRecent/10:])
	}
	return s
}

func (m *Memory) find(id uint64) (seenAlert, error) {
	i, ok := slices.BinarySearchFunc(m.recent, id, func(s seenAlert, id uint64) int { return int(int64(s.id) - int64(id)) })
	if !ok {
		return seenAlert{}, fmt.Errorf("the alert %d is not known, or too old", id)
	}
	return m.recent[i], nil
}

// allow makes an exception for alerts of this kind.
func (m *Memory) allow(k alertKind, similar bool, why string) (Allowed, error) {
	switch {
	case k.Cut && !similar:
		return Allowed{}, errors.New("the command line is too long to recognise it again; allow similar ones")
	case len(m.Allowed) >= maxAllowed:
		return Allowed{}, fmt.Errorf("there are %d exceptions already; remove some, or write them as patterns for -exceptions", len(m.Allowed))
	}
	if similar {
		k.Command, k.Cut = "", false
	}
	a := Allowed{ID: m.last + 1, Added: time.Now().UTC().Truncate(time.Second), Why: shorten(why, 500), Similar: similar, alertKind: k}
	for _, old := range m.Allowed {
		if old.alertKind == k && old.Similar == similar {
			return old, nil
		}
	}
	m.last++
	m.Allowed = append(m.Allowed, a)
	return a, m.changed()
}

func (m *Memory) forget(id int) error {
	i := slices.IndexFunc(m.Allowed, func(a Allowed) bool { return a.ID == id })
	if i < 0 {
		return fmt.Errorf("there is no exception with the number %d", id)
	}
	m.Allowed = slices.Delete(m.Allowed, i, i+1)
	return m.changed()
}

func (m *Memory) changed() error {
	m.use()
	data, err := json.MarshalIndent(m.Allowed, "", " ")
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(m.folder, "allowed.json"), data)
}

func (m *Memory) use() {
	m.engine.allowed = nil
	for _, a := range m.Allowed {
		m.engine.allowed = append(m.engine.allowed, a.exception())
	}
}

func (m *Memory) load() error {
	if data, err := os.ReadFile(filepath.Join(m.folder, "numbers")); err == nil {
		m.number, _ = strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	}
	data, err := os.ReadFile(filepath.Join(m.folder, "allowed.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &m.Allowed); err != nil {
		return fmt.Errorf("allowed.json: %w", err)
	}
	for _, a := range m.Allowed {
		m.last = max(m.last, a.ID)
	}
	m.use()
	return nil
}

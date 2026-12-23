package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

// schema is raised when a field is renamed, removed or changes its meaning. See docs/events.md.
const schema = 1

type record struct {
	Type string `json:"type"` // ready, exec, file, rename, read, delete, chmod, trace, socket, crash, connect, alert, response or stats
	Time string `json:"time"`
	Host string `json:"host"`

	// alert
	Rule     string   `json:"rule,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Attack   []string `json:"attack,omitempty"`
	Author   string   `json:"rule_author,omitempty"`
	URL      string   `json:"rule_url,omitempty"`
	AlertID  uint64   `json:"alert_id,omitempty"` // see numbers in learn.go

	// the program
	Container       string   `json:"container,omitempty"`
	ContainerID     string   `json:"container_id,omitempty"`
	PID             uint32   `json:"pid,omitempty"`
	ProcessID       string   `json:"process_id,omitempty"`
	PPID            uint32   `json:"ppid,omitempty"`
	ParentProcessID string   `json:"parent_process_id,omitempty"`
	UID             *uint32  `json:"uid,omitempty"`
	Chain           string   `json:"chain,omitempty"`
	Exe             string   `json:"exe,omitempty"`
	Link            string   `json:"link,omitempty"`
	Script          string   `json:"script,omitempty"`
	Args            []string `json:"args,omitempty"`
	Truncated       bool     `json:"args_truncated,omitempty"`
	Cwd             string   `json:"cwd,omitempty"`
	ParentArgs      []string `json:"parent_args,omitempty"`

	// what it did
	Path    string `json:"path,omitempty"`
	From    string `json:"from,omitempty"`
	Created bool   `json:"created,omitempty"`
	Emptied bool   `json:"emptied,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Target  uint32 `json:"target_pid,omitempty"`
	Signal  string `json:"signal,omitempty"`
	Dest    string `json:"dest,omitempty"`
	Proto   string `json:"proto,omitempty"`

	Shortened bool `json:"shortened,omitempty"` // see maxLine

	Intel *int `json:"intel_entries,omitempty"` // in ready and stats: encoding/json leaves out a name that two embedded types have

	*Ready
	*Stats
	*Response
}

// Ready is printed once, when the sensor watches.
type Ready struct {
	Schema     int      `json:"schema"`
	Version    string   `json:"version"`
	Kernel     string   `json:"kernel"`
	Rules      int      `json:"sigma_rules"`
	Skipped    []string `json:"sigma_skipped,omitempty"`
	Commit     string   `json:"sigma_commit"`
	Exceptions int      `json:"exceptions"`
	Services   []string `json:"services,omitempty"` // from -services
	Disabled   []string `json:"disabled,omitempty"` // events that this kernel cannot report
}

// Stats is printed every minute, when events were lost, and at the end. All numbers count from the start.
type Stats struct {
	Events     uint64            `json:"events"`
	Lost       uint64            `json:"lost"`
	LostByKind map[string]uint64 `json:"lost_by_kind,omitempty"`
	Alerts     uint64            `json:"alerts"`
	Suppressed uint64            `json:"suppressed"`                  // alerts dropped by an exception
	Repeated   uint64            `json:"repeated"`                    // alerts dropped as repetitions
	Skipped    uint64            `json:"skipped_by_kernel,omitempty"` // calls of an eBPF program that was already running on that CPU
	Limited    uint64            `json:"rate_limited"`                // alerts dropped because one container raised too many of the same kind
	Processes  int               `json:"processes"`                   // running now
	Uptime     int               `json:"uptime_s"`
}

// Output writes one JSON object per line.
type Output struct {
	w    *bufio.Writer
	line bytes.Buffer
	enc  *json.Encoder // writes to line
	host string
	tee  func([]byte) // gets a copy of all lines but those about single events
	boot time.Time    // when the machine started, to turn kernel times into dates
}

func NewOutput(w io.Writer, host string) *Output {
	o := &Output{w: bufio.NewWriterSize(w, 1<<16), host: host}
	o.enc = json.NewEncoder(&o.line)
	o.enc.SetEscapeHTML(false)
	return o
}

func (o *Output) write(r record, at time.Time) error {
	r.Host, r.Time = o.host, at.UTC().Format("2006-01-02T15:04:05.000000Z")
	o.line.Reset()
	if err := o.enc.Encode(r); err != nil {
		return err
	}
	if o.line.Len() > maxLine {
		r.shorten()
		o.line.Reset()
		if err := o.enc.Encode(r); err != nil {
			return err
		}
	}
	if o.tee != nil && (r.Type == "alert" || r.Type == "response" || r.Type == "ready" || r.Type == "stats") {
		o.tee(o.line.Bytes())
	}
	_, err := o.w.Write(o.line.Bytes())
	return err
}

// Docker cuts log lines at 16 KiB, and the pieces are no longer JSON. A line only gets so long
// when somebody fills names or arguments with characters that need six bytes, like \u0001.
const maxLine = 16000

func (r *record) shorten() {
	r.Shortened = true
	for _, s := range []*string{&r.Reason, &r.Chain, &r.Exe, &r.Link, &r.Script, &r.Cwd, &r.Path, &r.From} {
		*s = cut(*s, 1000)
	}
	for _, list := range []*[]string{&r.Args, &r.ParentArgs} {
		var short []string
		left := 2500
		for _, a := range *list {
			if left -= 3; left <= 0 { // quotes and comma
				break
			}
			a = cut(a, left)
			left -= jsonLen(a)
			short = append(short, a)
		}
		*list = short
	}
}

// cut returns the start of s that needs at most n bytes in JSON.
func cut(s string, n int) string {
	for i, c := range s {
		if n -= runeLen(c); n < 0 {
			return s[:i]
		}
	}
	return s
}

func jsonLen(s string) (n int) {
	for _, c := range s {
		n += runeLen(c)
	}
	return n
}

func runeLen(c rune) int {
	if c < ' ' || c == utf8.RuneError || c == '\u2028' || c == '\u2029' {
		return 6
	}
	if c == '"' || c == '\\' {
		return 2
	}
	return utf8.RuneLen(c)
}

// event prints an event unless alertsOnly is set, and then its alerts with their numbers.
func (o *Output) event(p *Proc, e Event, alerts []Alert, ids []uint64, alertsOnly bool) error {
	if alertsOnly && len(alerts) == 0 {
		return nil
	}
	uid, at := e.UID, o.boot.Add(time.Duration(e.Time))
	r := record{Type: "exec", Container: p.Container, ContainerID: p.ContainerID, PID: p.PID, ProcessID: p.ID(),
		UID: &uid, Chain: p.Chain(), Exe: p.Path, Link: p.Link, Args: p.CommandLine(), Truncated: p.Truncated}
	if p.seeded {
		r.Exe = p.Image // the folder is not known
	} else if p.File != p.Path {
		r.Script = p.File
	}
	if parent := p.ParentProcess(); parent != nil {
		r.PPID, r.ParentProcessID = parent.PID, parent.ID()
	}
	switch e.Type {
	case evExec:
		r.Cwd = p.Cwd
	case evFile:
		r.Type, r.Path, r.Created, r.Emptied = "file", e.Path, e.Created, e.Emptied
	case evRename:
		r.Type, r.Path, r.From = "rename", e.Path, e.From
	case evSymlink:
		r.Type, r.Path, r.From = "symlink", e.Path, e.From
	case evRead:
		r.Type, r.Path = "read", e.Path
	case evDelete:
		r.Type, r.Path = "delete", e.Path
	case evChmod:
		r.Type, r.Path, r.Mode = "chmod", e.Path, fmt.Sprintf("%04o", e.Mode)
	case evTrace:
		r.Type, r.Target = "trace", e.Target
	case evSocket:
		r.Type, r.Proto = "socket", socketKind(e)
	case evExit:
		r.Type, r.Signal = "crash", crashSignals[e.Signal]
	case evConnect:
		r.Type, r.Dest, r.Proto = "connect", e.Dest.String(), "tcp"
		if e.UDP {
			r.Proto = "udp"
		}
	}
	if !alertsOnly {
		if err := o.write(r, at); err != nil {
			return err
		}
	}
	for i, a := range alerts {
		r.AlertID = ids[i]
		r.Type, r.Rule, r.Severity, r.Reason, r.Attack, r.Author, r.URL = "alert", a.Rule, a.Severity, a.Reason, a.Attack, a.Author, a.URL
		if q := p.Parent(); sameContainer(p, q) { // the program before it in chain
			r.ParentArgs = q.CommandLine()
		}
		if err := o.write(r, at); err != nil {
			return err
		}
	}
	return nil
}

func socketKind(e Event) string {
	if e.Family == 17 { // AF_PACKET
		return "packet"
	}
	return fmt.Sprintf("raw:%d", e.Proto)
}

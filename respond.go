package main

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// A Responder pauses programs that an alert is about, until somebody decides whether it was a false alarm.
// Pausing loses nothing: a program that is released goes on where it was.
type Responder struct {
	mode   string // what is paused without asking: "", "program" or "container"
	level  string // from this severity on
	folder string // keeps what has to survive a restart
	tree   *Tree
	holds  map[int]*Hold
	last   int
	report func(Response)
	system signaller
	now    func() time.Time

	checked time.Time
	failed  time.Time // when a missing permission was reported
	soon    bool      // see tick
}

const lookSoon = 20 * time.Millisecond

// Hold is a program with everything it started, or a container, that is paused.
type Hold struct {
	ID          int            `json:"hold"`
	Scope       string         `json:"scope"` // "program" or "container"
	By          string         `json:"by"`    // the rule, or "user"
	Since       time.Time      `json:"since"`
	Container   string         `json:"container"`
	ContainerID string         `json:"container_id"`
	Chain       string         `json:"chain"`
	Args        []string       `json:"args"`
	Reason      string         `json:"reason"`
	Severity    string         `json:"severity,omitempty"`
	Alerts      []uint64       `json:"alerts"`          // their numbers
	Kinds       []alertKind    `json:"kinds,omitempty"` // of these alerts
	Root        string         `json:"root"`            // ID of the program that began it, see culprit
	Processes   []*HeldProcess `json:"processes"`

	resumed bool // reported that somebody else resumed a program
}

type HeldProcess struct {
	PID   uint32 `json:"pid"`
	Start uint64 `json:"start"`
	Own   uint32 `json:"own_pid"` // for the sensor, see nested
	Name  string `json:"name"`

	stopped bool // seen in that state
	looks   int  // how often it was not
}

// Response is the line in the output about what was done.
type Response struct {
	Hold    int    `json:"hold,omitempty"`
	Action  string `json:"action"` // paused, released, killed, ended, resumed, skipped, allowed, forgotten or failed
	Scope   string `json:"scope,omitempty"`
	By      string `json:"by,omitempty"`
	Count   int    `json:"processes_held,omitempty"`
	Alert   uint64 `json:"-"` // see record
	Message string `json:"message,omitempty"`
}

// signaller is the part that needs the kernel, so that tests can do without.
type signaller interface {
	find(pid uint32, start uint64) (own uint32, err error)
	send(own uint32, start uint64, s unix.Signal) error
	state(own uint32, start uint64) (byte, error) // like in /proc/PID/stat; errGone if the process has ended
}

var errGone = errors.New("the process has ended")

type linux struct {
	pids *ebpf.Program // lists the numbers of processes, if they are not the same as in the kernel
}

func (l linux) find(pid uint32, start uint64) (uint32, error) {
	if l.pids == nil {
		return pid, nil
	}
	data, err := readAll(l.pids)
	if err != nil {
		return 0, err
	}
	for le := binary.LittleEndian; len(data) >= 16; data = data[16:] {
		if le.Uint32(data) == pid && le.Uint64(data[8:]) == start {
			return le.Uint32(data[4:]), nil
		}
	}
	return 0, errGone
}

// state also compares the time of the start: the number of a process is used again after its end.
func (linux) state(pid uint32, start uint64) (byte, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, errGone
	}
	return parseStat(string(data), start)
}

func parseStat(stat string, start uint64) (byte, error) {
	f := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:]) // the name can contain anything
	if len(f) < 20 {
		return 0, errGone
	}
	ticks, err := strconv.ParseUint(f[19], 10, 64)
	if want := start / 1e7; err != nil || ticks+1 < want || ticks > want+1 || f[0] == "Z" || f[0] == "X" { // hundredths of a second
		return 0, errGone
	}
	return f[0][0], nil
}

func (l linux) send(pid uint32, start uint64, s unix.Signal) error {
	fd, err := unix.PidfdOpen(int(pid), 0) // from here on, the number cannot come to mean another process
	if err == nil {
		defer unix.Close(fd)
	} else if errors.Is(err, unix.ESRCH) {
		return errGone
	}
	if _, gone := l.state(pid, start); gone != nil {
		return gone
	}
	if err == nil {
		err = unix.PidfdSendSignal(fd, s, nil, 0)
	}
	if err != nil && !errors.Is(err, unix.ESRCH) { // Linux before 5.3, or not allowed in this container
		err = unix.Kill(int(pid), s)
	}
	if errors.Is(err, unix.ESRCH) {
		return errGone
	}
	return err
}

func NewResponder(tree *Tree, mode, level, folder string) *Responder {
	return &Responder{mode: mode, level: level, folder: folder, tree: tree, holds: map[int]*Hold{}, report: func(Response) {}, system: linux{}, now: time.Now}
}

var severities = []string{"informational", "low", "medium", "high", "critical"}

func atLeast(severity, level string) bool {
	return slices.Index(severities, severity) >= slices.Index(severities, level)
}

// culprit returns the first program below the service, which leads to p. It returns nil if that is the service itself:
// pausing it would stop the work of everyone who uses it.
func culprit(p *Proc) (root *Proc) {
	for q, i := p, 0; q != nil && i <= maxDepth && q.Container == p.Container; q, i = q.parent, i+1 {
		// A service that runs a script of the image is a part of the application, for example a worker.
		if !q.byService || q.Service && q.command.script != "" && !q.written {
			break
		}
		root = q
	}
	if root == nil && p.Origin == "" {
		return p
	}
	return root
}

// under returns the running processes that root became or started.
func (r *Responder) under(root *Proc) (out []*Proc) {
	for _, p := range r.tree.procs {
		for q, i := p, 0; q != nil && i <= 2*maxDepth && p.Container == root.Container; q, i = q.parent, i+1 {
			if q.PID == root.PID && q.Start == root.Start {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func (r *Responder) inContainer(id string) (out []*Proc) {
	for _, p := range r.tree.procs {
		if id != "" && p.ContainerID == id {
			out = append(out, p)
		}
	}
	return out
}

// consider pauses what a serious alert is about.
func (r *Responder) consider(s seenAlert) {
	p, a, id := s.p, s.alert, s.id
	if r.mode == "" || p.Container == "" || !atLeast(a.Severity, r.level) {
		return
	}
	for _, h := range r.holds { // already paused, but its last events come only now
		if h.about(p) {
			h.note(s)
			r.save()
			return
		}
	}
	_, err := r.pause(p, r.mode, a.Rule, s)
	switch {
	case err == nil:
	case errors.Is(err, errService) || errors.Is(err, errGone): // whoever reads the alert must not think that it is contained
		r.report(Response{Action: "skipped", Alert: id, Message: err.Error()})
	case r.now().Sub(r.failed) > time.Minute:
		r.failed = r.now()
		r.report(Response{Action: "failed", Alert: id, Message: err.Error()})
	}
}

func (h *Hold) has(p *Proc) bool {
	return h.Scope == "container" && h.ContainerID == p.ContainerID ||
		slices.ContainsFunc(h.Processes, func(x *HeldProcess) bool { return x.PID == p.PID && x.Start == p.Start })
}

func (h *Hold) note(s seenAlert) {
	h.Alerts = append(h.Alerts[max(0, len(h.Alerts)-99):], s.id)
	if !slices.Contains(h.Kinds, s.kind) && len(h.Kinds) < 100 {
		h.Kinds = append(h.Kinds, s.kind)
	}
}

// about tells whether p is held, or belonged to it: a program that ended before it could be paused.
func (h *Hold) about(p *Proc) bool {
	root := culprit(p)
	return h.has(p) || h.Scope == "program" && root != nil && h.Root == root.ID()
}

var errService = errors.New("the alert is about the service itself; only its whole container can be paused")

// pause holds a program or its container, because of an alert or, if s is empty, only because the user wants it.
func (r *Responder) pause(p *Proc, scope, by string, s seenAlert) (*Hold, error) {
	procs, first := r.inContainer(p.ContainerID), ""
	if scope == "program" {
		root := culprit(p)
		if root == nil {
			return nil, errService
		}
		procs, first = r.under(root), root.ID()
	}
	h := &Hold{ID: r.last + 1, Scope: scope, By: by, Since: r.now().UTC().Truncate(time.Second), Container: p.Container, ContainerID: p.ContainerID,
		Chain: p.Chain(), Args: cutArgs(p.CommandLine()), Reason: s.alert.Reason, Severity: s.alert.Severity, Root: first}
	if s.id != 0 {
		h.note(s)
	}
	slices.SortFunc(procs, func(a, b *Proc) int { return cmp.Compare(a.Start, b.Start) }) // parents first: they could start more
	var err error
	for _, q := range procs {
		if e := r.hold(h, q); e != nil && !errors.Is(e, errGone) {
			err = e
		}
	}
	if len(h.Processes) == 0 {
		return nil, cmp.Or(err, errGone)
	}
	r.last++
	r.holds[h.ID] = h
	r.save()
	r.report(Response{Hold: h.ID, Action: "paused", Scope: scope, By: by, Count: len(h.Processes), Alert: s.id, Message: h.Reason})
	return h, err
}

func cutArgs(args []string) []string {
	r := record{Args: args}
	if r.shorten(); jsonLen(strings.Join(args, "")) > 2000 {
		return r.Args
	}
	return args
}

func (r *Responder) hold(h *Hold, p *Proc) error {
	if h.has(p) && h.Scope == "program" {
		return nil
	}
	own, err := r.system.find(p.PID, p.Start)
	if err != nil || own == uint32(os.Getpid()) {
		return err
	}
	if err := r.system.send(own, p.Start, unix.SIGSTOP); err != nil {
		if errors.Is(err, unix.EPERM) {
			err = errors.New("no permission to pause programs: the sensor needs CAP_KILL")
		} else if errors.Is(err, unix.EACCES) {
			err = errors.New("no permission to pause programs: AppArmor or SELinux on this host forbids it, see docs/respond.en.md")
		}
		return err
	}
	h.Processes = append(h.Processes, &HeldProcess{PID: p.PID, Start: p.Start, Own: own, Name: p.Image})
	r.soon = true
	return nil
}

// follow pauses what a paused program or container still starts, and notices the end of processes.
func (r *Responder) follow(e Event) {
	if len(r.holds) == 0 || e.Type != evFork && e.Type != evExec && e.Type != evExit {
		return
	}
	p := r.tree.procs[e.PID]
	for id, h := range r.holds {
		if e.Type == evExit {
			before := len(h.Processes)
			h.Processes = slices.DeleteFunc(h.Processes, func(x *HeldProcess) bool { return x.PID == e.PID })
			if len(h.Processes) == 0 {
				r.finish(id, "ended", "")
			} else if before != len(h.Processes) {
				r.save()
			}
			continue
		}
		if p == nil || slices.ContainsFunc(h.Processes, func(x *HeldProcess) bool { return x.PID == p.PID && x.Start == p.Start }) {
			continue
		}
		child := h.Scope == "container" && h.ContainerID == p.ContainerID
		if !child && e.Type == evFork && p.parent != nil {
			child = h.has(p.parent)
		}
		if child && r.hold(h, p) == nil {
			r.save()
		}
	}
}

// tick looks whether the paused programs still are. A program with the same user can resume them.
// A signal takes a moment. Until a program was seen stopped, nobody can say that it was resumed, so tick looks
// again soon, but only a few times: then either somebody resumes it all the time, or it waits for a disk.
func (r *Responder) tick() {
	every := 500 * time.Millisecond
	if r.soon {
		every = lookSoon
	}
	if len(r.holds) == 0 {
		r.soon = false
		return
	}
	if r.now().Sub(r.checked) < every {
		return
	}
	r.checked, r.soon = r.now(), false
	for id, h := range r.holds {
		h.Processes = slices.DeleteFunc(h.Processes, func(x *HeldProcess) bool {
			state, err := r.system.state(x.Own, x.Start)
			if err != nil {
				return true
			}
			if state == 'T' || state == 't' {
				x.stopped = true
				return false
			}
			if x.looks++; !x.stopped && x.looks < 5 {
				r.soon = true
			}
			if (x.stopped || x.looks >= 8 && state != 'D') && !h.resumed {
				h.resumed = true
				r.report(Response{Hold: id, Action: "resumed", Message: "somebody else resumed " + x.Name + "; it was paused again"})
			}
			return errors.Is(r.system.send(x.Own, x.Start, unix.SIGSTOP), errGone)
		})
		if len(h.Processes) == 0 {
			r.finish(id, "ended", "")
		}
	}
}

func (r *Responder) finish(id int, action, message string) {
	h := r.holds[id]
	delete(r.holds, id)
	r.save()
	r.report(Response{Hold: id, Action: action, Scope: h.Scope, By: h.By, Count: len(h.Processes), Message: message})
}

// decide ends a hold: the programs go on, or are killed.
func (r *Responder) decide(id int, kill bool) error {
	h := r.holds[id]
	if h == nil {
		return fmt.Errorf("nothing with the number %d is paused", id)
	}
	signal, action := unix.SIGCONT, "released"
	if kill {
		signal, action = unix.SIGKILL, "killed"
	}
	var failed error
	for _, x := range slices.Backward(h.Processes) { // children first, so that a shell does not go on after the end of one
		if slices.ContainsFunc(slices.Collect(maps.Values(r.holds)), func(o *Hold) bool { return !kill && o != h && o.covers(x) }) {
			continue // also part of another decision
		}
		if err := r.system.send(x.Own, x.Start, signal); err != nil && !errors.Is(err, errGone) {
			failed = err
		}
	}
	if failed != nil {
		return failed
	}
	r.finish(id, action, "")
	return nil
}

func (h *Hold) covers(x *HeldProcess) bool {
	return slices.ContainsFunc(h.Processes, func(y *HeldProcess) bool { return y.PID == x.PID && y.Start == x.Start })
}

// --- after a restart --------------------------------------------------------------------

func (r *Responder) save() {
	if r.folder == "" {
		return
	}
	list := slices.SortedFunc(maps.Values(r.holds), func(a, b *Hold) int { return a.ID - b.ID })
	data, err := json.Marshal(struct {
		Last  int     `json:"last"`
		Holds []*Hold `json:"holds"`
	}{r.last, list})
	if err == nil {
		err = replaceFile(filepath.Join(r.folder, "holds.json"), data)
	}
	if err != nil {
		log.Printf("warning: cannot remember what is paused: %v", err)
	}
}

// load reads what was paused before the sensor was restarted.
func (r *Responder) load() error {
	data, err := os.ReadFile(filepath.Join(r.folder, "holds.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var saved struct {
		Last  int
		Holds []*Hold
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("holds.json: %w", err)
	}
	r.last = saved.Last
	for _, h := range saved.Holds {
		r.holds[h.ID] = h
	}
	r.checked = time.Time{}
	return nil
}

// replaceFile writes a file so that a crash leaves the old or the new one.
func replaceFile(name string, data []byte) error {
	if err := os.WriteFile(name+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}

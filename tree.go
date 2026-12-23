package main

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

const maxDepth = 64

// Proc is one program image. A process that calls exec again gets a new Proc
// whose parent is the previous image, so "sh" replaced by "id" stays visible.
type Proc struct {
	PID         uint32
	UID         uint32
	Start       uint64 // when the process was created, in nanoseconds since boot
	Image       string // base name of the program (for a script: its interpreter)
	Path        string // full path of Image as given to exec
	File        string // the script, or the same as Path
	Cwd         string // working directory at the time of exec
	Args        []string
	Truncated   bool
	Unlinked    bool   // the program has no file on any disk
	Container   string // short container ID, empty on the host
	ContainerID string // the whole ID

	// What the rules ask about the ancestors, worked out once when a program starts.
	// Searching upwards instead could be defeated with a long enough chain of programs.
	Service   bool   // Image is a service
	Origin    string // the service that this program is or belongs to
	Via       string // the service that started this program through a shell
	Installer bool   // a package manager that installs, or something it started
	installs  bool   // what it starts is part of the installation too
	script    bool   // a shell that runs a script of package.json: "npm start" always goes through one

	parent *Proc
	execed bool // false: a fork that still runs its parent's image
	seeded bool // running before the sensor; its folder is not known
	depth  int
	loader []string // "ld-linux.so --option" in front of Args
}

// CommandLine returns the arguments, with those of the dynamic loader if it was used to start the program.
func (p *Proc) CommandLine() []string { return slices.Concat(p.loader, p.Args) }

// ID names a process uniquely, also after its PID is used again.
func (p *Proc) ID() string { return fmt.Sprintf("%d-%d", p.PID, p.Start) }

// Parent returns the closest earlier image that was really started with exec.
func (p *Proc) Parent() *Proc {
	for q := p.parent; q != nil; q = q.parent {
		if q.execed {
			return q
		}
	}
	return nil
}

// ParentProcess returns the image that the parent process ran, passing over earlier images of p itself.
func (p *Proc) ParentProcess() *Proc {
	q := p.parent
	for q != nil && q.PID == p.PID {
		q = q.parent
	}
	return q
}

// Chain is the ancestry inside the same container, oldest first, like "node > sh > id".
func (p *Proc) Chain() string {
	names := []string{p.Image}
	for q := p.Parent(); sameContainer(p, q) && len(names) < 8; q = q.Parent() {
		names = append([]string{q.Image}, names...)
	}
	return strings.Join(names, " > ")
}

// sameContainer tells whether q, an ancestor, belongs to what p can blame. Only a start from
// the host cuts the ancestry: with enough rights a process can move to a cgroup with another ID.
func sameContainer(p, q *Proc) bool {
	return q != nil && (q.Container == p.Container || q.Container != "")
}

type Tree struct {
	procs    map[uint32]*Proc
	services map[string]bool // more service names, from -services
}

func NewTree() *Tree { return &Tree{procs: map[uint32]*Proc{}, services: map[string]bool{}} }

func (t *Tree) link(p, parent *Proc) {
	if parent != nil && parent.depth < maxDepth {
		p.parent, p.depth = parent, parent.depth+1
	}
	t.procs[p.PID] = p
}

// inherit fills in what depends on the image that ran before, q (nil if unknown).
func (t *Tree) inherit(p, q *Proc) {
	p.Service = isService(p, t.services)
	p.Installer, p.installs = isInstaller(p)
	if sameContainer(p, q) {
		p.Origin = q.Origin
		p.script = shells[p.Image] && (usesInstaller(q) && !q.installs || shells[q.Image] && q.script)
		if shells[q.Image] && !q.script {
			p.Via = q.Origin
		} else if !q.Service {
			p.Via = q.Via
		}
		if q.installs {
			p.Installer, p.installs = true, true
		}
	}
	if p.Service {
		p.Origin = p.Image
	}
}

// Apply updates the tree and returns the new image for exec events.
// Exited processes leave the map; their children still point to them.
func (t *Tree) Apply(e Event) *Proc {
	switch e.Type {
	case evFork:
		p := &Proc{}
		parent := t.procs[e.PPID]
		if parent != nil {
			*p = *parent
			p.parent, p.depth, p.execed = nil, 0, false
		}
		p.PID, p.UID, p.Start = e.PID, e.UID, e.Start
		t.link(p, parent)
	case evExit:
		delete(t.procs, e.PID)
	case evExec:
		p := &Proc{PID: e.PID, UID: e.UID, Start: e.Start, Path: absolute(e.Cwd, e.Interp), File: absolute(e.Cwd, e.File), Cwd: e.Cwd,
			Args: e.Args, Truncated: e.Truncated, Unlinked: e.Unlinked, ContainerID: containerID(e.Cgroup), execed: true}
		if i := loaded(path.Base(e.Interp), e.Args); i > 0 { // "ld-linux.so /srv/program"
			p.Path, p.loader, p.Args = absolute(e.Cwd, e.Args[i]), e.Args[:i], e.Args[i:]
			p.File = p.Path
		}
		if multicall[path.Base(p.Path)] && len(e.Args) > 1 && strings.HasPrefix(e.Args[1], "--coreutils-prog-shebang=") {
			p.Path = p.File // "/usr/bin/id" is a script for /usr/bin/coreutils
		}
		p.Image = imageName(path.Base(p.Path), p.Args)
		prev := t.procs[e.PID]
		if prev == nil || prev.Start != e.Start { // the end of an earlier process with this PID was lost
			prev = t.procs[e.PPID]
		}
		// A process with enough rights can move itself out of the container's cgroup.
		if p.ContainerID == "" && prev != nil {
			p.ContainerID = prev.ContainerID
		}
		p.Container = short(p.ContainerID)
		t.link(p, prev)
		t.inherit(p, prev)
		return p
	}
	return nil
}

// Seed adds the processes that were already running.
func (t *Tree) Seed(events []Event) {
	for _, e := range events {
		p := &Proc{PID: e.PID, UID: e.UID, Start: e.Start, Image: imageName(e.File, e.Args), Args: e.Args,
			Truncated: e.Truncated, ContainerID: containerID(e.Cgroup), execed: true, seeded: true}
		p.Container = short(p.ContainerID)
		p.Path = "/" + p.Image // the folder is not known
		t.procs[p.PID] = p
	}
	for _, e := range events {
		if parent := t.procs[e.PPID]; e.PPID != e.PID && parent != nil {
			t.procs[e.PID].parent = parent
		}
	}
	done := map[*Proc]bool{}
	var visit func(p *Proc)
	visit = func(p *Proc) { // parents first
		if p == nil || done[p] {
			return
		}
		done[p] = true
		visit(p.parent)
		if p.ContainerID == "" && p.parent != nil { // as in Apply. It can also be in a cgroup far below that of its container
			p.ContainerID, p.Container = p.parent.ContainerID, p.parent.Container
		}
		t.inherit(p, p.parent)
	}
	for _, e := range events {
		visit(t.procs[e.PID])
	}
}

func (t *Tree) hasContainers() bool {
	for _, p := range t.procs {
		if p.Container != "" {
			return true
		}
	}
	return false
}

func absolute(cwd, name string) string {
	switch {
	case path.IsAbs(name):
		return path.Clean(name)
	case name == "" || cwd == "":
		return name
	}
	return path.Join(cwd, name)
}

// imageName names a program. Tools like busybox are one file with many names, so
// there the arguments tell which one it is: "/bin/sh", or "busybox sh".
func imageName(base string, args []string) string {
	if !multicall[base] || len(args) == 0 {
		return base
	}
	if name := path.Base(strings.TrimPrefix(args[0], "-")); !multicall[name] {
		return name
	}
	for _, a := range args[1:] {
		if name, ok := strings.CutPrefix(a, "--coreutils-prog-shebang="); ok {
			return path.Base(name)
		}
		if name, ok := strings.CutPrefix(a, "--coreutils-prog="); ok {
			return path.Base(name)
		}
		if strings.HasPrefix(a, "-") {
			break
		}
		if !multicall[path.Base(a)] {
			return path.Base(a)
		}
	}
	return base
}

var (
	reLoader    = regexp.MustCompile(`^(ld(-linux.*|-musl.*|64|-[0-9.]+)?|libc(\.musl-.*)?)\.so(\.\d+)?$`)
	loaderValue = set("--library-path", "--preload", "--argv0", "--audit", "--inhibit-rpath", "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask")
)

// loaded returns the position of the program that the dynamic loader was told to run, or 0.
func loaded(image string, args []string) int {
	if !reLoader.MatchString(image) {
		return 0
	}
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--" && i+1 < len(args):
			return i + 1
		case loaderValue[args[i]]:
			i++
		case !strings.HasPrefix(args[i], "-"):
			return i
		}
	}
	return 0
}

var (
	multicall   = set("busybox", "toybox", "coreutils")
	reContainer = regexp.MustCompile(`[0-9a-f]{64}`)
)

func containerID(cgroup string) string {
	if strings.HasPrefix(cgroup, "libpod-conmon-") || strings.HasPrefix(cgroup, "crio-conmon-") { // helpers of Podman and CRI-O, outside the container
		return ""
	}
	return reContainer.FindString(cgroup)
}

func short(id string) string { return id[:min(12, len(id))] }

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
	Path        string // full path of Image
	Link        string // the name given to exec, if it hides which program that is, like "/tmp/x" for /bin/sh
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
	manager   string // the package manager that it is, like "npm", whatever it was told to do
	Installer bool   // a package manager that installs, or something it started
	installs  bool   // what it starts is part of the installation too
	script    bool   // a shell that runs a script of package.json: "npm start" always goes through one

	byService bool // the service, or something it started, started this program. Not for the scripts of package.json
	written   bool // a service wrote this program or its script

	real    string   // path of the program file
	given   string   // path of the program or script as it was given
	renamed string   // severity, if a service gave a program of the system another name and that was used
	unclear bool     // nobody can tell which program it is
	command command  // for a shell or an interpreter
	loader  []string // "ld-linux.so --option" in front of Args
	called  string   // the first argument, if the loader gives the program another one
	parent  *Proc
	execed  bool // false: a fork that still runs its parent's image
	seeded  bool // running before the sensor; its folder is not known
	depth   int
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

// lineage is the part of the chain from the first service on. What started the service, like the shell
// in "sh > node", cannot be found out any more after a restart of the sensor.
func (p *Proc) lineage() string {
	names, first := []string{p.Image}, 0
	if !p.Service {
		first = -1
	}
	for q, i := p.Parent(), 0; sameContainer(p, q) && i < maxDepth; q, i = q.Parent(), i+1 {
		if names = append(names, q.Image); q.Service {
			first = len(names) - 1
		}
	}
	if first < 0 {
		return p.Chain()
	}
	names = names[:min(first+1, 8)]
	slices.Reverse(names)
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
	names    *Names
}

func NewTree() *Tree {
	return &Tree{procs: map[uint32]*Proc{}, services: map[string]bool{}, names: NewNames()}
}

func (t *Tree) link(p, parent *Proc) {
	if parent != nil && parent.depth >= maxDepth { // forget what is above it, but not what started p
		last := *parent
		last.parent, last.depth, last.execed = nil, 0, true
		parent = &last
	}
	if parent != nil {
		p.parent, p.depth = parent, parent.depth+1
	}
	t.procs[p.PID] = p
}

// inherit fills in what depends on the image that ran before, q (nil if unknown).
func (t *Tree) inherit(p, q *Proc) {
	names := t.names.in(p.Container)
	if p.command = commandOf(p); p.command.given != "" {
		at := names.places(p.Cwd, p.command.given)
		p.command.script, p.command.unclear, p.command.hidden = at.found[0].path, at.unclear, at.hidden
		for _, other := range at.found { // a link that may not have been changed is no reason to trust something else
			p.command.unclear = p.command.unclear || installerName(other.path) != installerName(p.command.script)
		}
		if names != nil && names.dropped && !reSystem.MatchString(p.command.script) {
			p.command.unclear = true
		}
	}
	if p.manager, p.Installer, p.installs = isInstaller(p); names != nil && names.fakes[p.manager] {
		p.manager, p.Installer, p.installs = "", false, false
	}
	p.Service = isService(p, t.services)
	if sameContainer(p, q) {
		p.Origin = q.Origin
		p.Service = p.Service || q.Origin != "" && reService.MatchString(p.Image) // only the system starts tools like supervisord
		p.byService = q.Origin != "" && !q.script && !(q.Installer || runners[q.manager])
		p.script = shells[p.Image] && (runners[q.manager] && !q.installs || shells[q.Image] && q.script)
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
		prev := t.procs[e.PID]
		if prev == nil || prev.Start != e.Start { // the end of an earlier process with this PID was lost
			prev = t.procs[e.PPID]
		}
		// A process with enough rights can move itself out of the container's cgroup.
		if p.ContainerID == "" && prev != nil {
			p.ContainerID = prev.ContainerID
		}
		p.Container = short(p.ContainerID)
		t.identify(p, e)
		t.link(p, prev)
		t.inherit(p, prev)
		return p
	}
	return nil
}

// identify finds out which program was started. A link can have any name, so that of the file counts.
// Only the links of the system can say more than the file, for example "reboot" for systemctl.
func (t *Tree) identify(p *Proc, e Event) {
	names, args, byService := t.names.in(p.Container), p.Args, false
	p.given = under(e.Cwd, e.File)
	if p.real = e.Exe; e.Exe == "" {
		if p.real, byService, _ = names.program(e.Cwd, e.Interp); !tellsMore(path.Base(p.real)) {
			if first := names.original(e.ID, ""); first != "" {
				p.real, byService = first, true
			}
		}
	} else if first := names.original(e.ID, e.Exe); first != "" && first != e.Exe && (!reSystem.MatchString(e.Exe) || tellsMore(path.Base(first))) {
		p.real, byService = first, true
	} else if p.Path != e.Exe {
		byService = names.places(e.Cwd, e.Interp).follows
	}
	if i := loaded(path.Base(p.real), e.Args); i > 0 { // "ld-linux.so /srv/program"
		p.Path, p.loader, p.Args, p.given = absolute(e.Cwd, e.Args[i]), e.Args[:i], e.Args[i:], under(e.Cwd, e.Args[i])
		p.real, byService, p.unclear = names.program(e.Cwd, e.Args[i])
		if e.Truncated && i == len(e.Args)-1 {
			p.unclear = true
		}
		p.File, args = p.Path, p.Args
		if p.called = calledBy(p.loader); p.called != "" {
			args = append([]string{p.called}, p.Args[1:]...)
		}
	}
	if len(args) > 1 && isMulticall(path.Base(p.Path)) && strings.HasPrefix(args[1], "--coreutils-prog-shebang=") {
		p.Path = p.File // "/usr/bin/id" is a script for /usr/bin/coreutils
		if len(args) > 2 && path.IsAbs(args[2]) {
			p.Path = path.Clean(args[2]) // and the script "#!/usr/bin/env python3" has it as its interpreter
		}
	}
	if e.Truncated && len(args) > 0 { // the last one is cut
		args = args[:len(args)-1]
	}
	given, real := path.Base(p.Path), path.Base(p.real)
	p.Image = imageName(real, args)
	p.unclear = p.unclear || e.Truncated && (isMulticall(p.Image) || reLoader.MatchString(p.Image))
	switch bySystem := !byService && reSystem.MatchString(p.Path); {
	case p.Image != real: // one file with many names, and the arguments told which one it is
	case sameKind(given, real), bySystem && (!telling(real) || intruderTools[given].Rule != "" && intruderTools[real].Rule != ""),
		!bySystem && !byService && !telling(real) && !reSystem.MatchString(p.real):
		p.Image = imageName(given, args)
	}
	script := p.File != p.Path
	if p.Path != p.real && (p.Image != given || byService) {
		if byService && reSystem.MatchString(p.real) && p.Image != given {
			if p.renamed = "low"; saysMuch(p.Image) || tellsMore(real) || telling(given) { // the last one: something else that is called "mysqld"
				p.renamed = "medium"
			}
		}
		p.Link, p.Path = p.Path, p.real
	}
	if !script {
		p.File = p.Path
	} else if file := names.places(e.Cwd, e.File).found[0].path; path.Base(file) != path.Base(p.File) {
		p.Link, p.File = p.File, file
	}
}

// calledBy returns the first argument that the loader gives to the program. The last option counts.
func calledBy(loader []string) (name string) {
	for i := 1; i < len(loader); i++ {
		if value, ok := strings.CutPrefix(loader[i], "--argv0="); ok {
			name = value
		} else if loaderValue[loader[i]] && i+1 < len(loader) {
			if i++; loader[i-1] == "--argv0" {
				name = loader[i]
			}
		}
	}
	return name
}

// tellsMore is telling, or true for a program that can be many others.
func tellsMore(name string) bool {
	return telling(name) || isMulticall(name) || reLoader.MatchString(name)
}

// saysMuch tells whether the rules look for a program, so that another name would hide it.
func saysMuch(name string) bool {
	return tellsMore(name) || lookAround[name] || packageTools[name]
}

// ofSystem tells whether p is a program of the system, and not another one with its name.
func (p *Proc) ofSystem() bool {
	return p.seeded || reSystem.MatchString(p.Path) && reSystem.MatchString(p.real)
}

// telling tells whether a name means something to the rules wherever the file is.
func telling(name string) bool {
	return shells[name] || reService.MatchString(name) || intruderTools[name].Rule != ""
}

// sameKind tells whether two names of a program mean the same, like "python" and "python3.13".
func sameKind(a, b string) bool {
	x, y := reService.FindStringSubmatch(a), reService.FindStringSubmatch(b)
	return shells[a] && shells[b] || x != nil && y != nil && x[1] == y[1]
}

// Seed adds the processes that were already running.
func (t *Tree) Seed(events []Event) {
	for _, e := range events {
		p := &Proc{PID: e.PID, UID: e.UID, Start: e.Start, Image: imageName(e.File, e.Args), Args: e.Args,
			Truncated: e.Truncated, ContainerID: containerID(e.Cgroup), execed: true, seeded: true}
		p.Container = short(p.ContainerID)
		if len(e.Args) > 0 { // python3 is a link to python3.13. An exec event has the name that was used, and exceptions must fit both
			if given := path.Base(e.Args[0]); strings.HasPrefix(p.Image, given) && reAddedVersion.MatchString(p.Image[len(given):]) {
				p.Image = given
			}
		}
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

var reAddedVersion = regexp.MustCompile(`^[-.]?\d[\d.]*$`)

// imageName names a program. Tools like busybox are one file with many names, so
// there the arguments tell which one it is: "/bin/sh", or "busybox sh".
func imageName(base string, args []string) string {
	if len(args) == 0 {
		return base
	}
	name := path.Base(strings.TrimPrefix(args[0], "-"))
	if aliases[base][name] {
		return name
	}
	if !isMulticall(base) || name == "." || name == "/" {
		return base
	}
	if !isMulticall(name) {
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
		if !isMulticall(path.Base(a)) {
			return path.Base(a)
		}
	}
	return base
}

var (
	reLoader    = newNameRule(`^(ld(-linux.*|-musl.*|64|-[0-9.]+)?|libc(\.musl-.*)?)\.so(\.\d+)?$`)
	loaderValue = set("--library-path", "--preload", "--argv0", "--audit", "--inhibit-rpath", "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask")
)

// loaded returns the position of the program that the dynamic loader was told to run, or 0.
func loaded(image string, args []string) int {
	if !reLoader.MatchString(image) {
		return 0
	}
	if strings.Contains(image, "musl") && len(args) > 0 && path.Base(args[0]) == "ldd" { // only shows the libraries
		return 0
	}
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--" && i+1 < len(args):
			return i + 1
		case args[i] == "--list" || args[i] == "--verify": // does not start it
			return 0
		case loaderValue[args[i]]:
			i++
		case !strings.HasPrefix(args[i], "--"): // "-x" is a file
			return i
		}
	}
	return 0
}

var (
	// Programs that do something else when they are called by one of these names.
	aliases = map[string]map[string]bool{
		"systemctl":            set("halt", "poweroff", "reboot", "shutdown", "telinit"),
		"kmod":                 set("insmod", "modprobe", "rmmod", "lsmod"),
		"pgrep":                set("pkill"),
		"xtables-nft-multi":    set("iptables", "ip6tables", "iptables-nft"),
		"xtables-legacy-multi": set("iptables", "ip6tables", "iptables-legacy"),
		"k3s":                  set("kubectl", "crictl", "ctr"),
		"dropbearmulti":        set("dbclient", "ssh", "scp"),
		"redis-server":         set("redis-sentinel", "redis-check-rdb", "redis-check-aof"),
		"valkey-server":        set("valkey-sentinel", "valkey-check-rdb", "valkey-check-aof", "redis-sentinel", "redis-check-rdb", "redis-check-aof"),
	}
	reContainer = regexp.MustCompile(`[0-9a-f]{64}`)
)

// isMulticall is true for busybox, also under names like busybox-extras, and similar programs.
func isMulticall(name string) bool {
	return strings.HasPrefix(name, "busybox") || strings.HasPrefix(name, "toybox") || name == "coreutils"
}

func containerID(cgroup string) string { return containerOf.of(cgroup) }

var containerOf = remember(func(cgroup string) string {
	if strings.HasPrefix(cgroup, "libpod-conmon-") || strings.HasPrefix(cgroup, "crio-conmon-") { // helpers of Podman and CRI-O, outside the container
		return ""
	}
	return reContainer.FindString(cgroup)
})

func short(id string) string { return id[:min(12, len(id))] }

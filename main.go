// mini-edr: an eBPF sensor for programs, crashes, files and connections, with rules.
package main

import (
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

//go:embed bpf/edr.bpf.o
var bpfObject []byte

var version = "dev" // set by the build

type options struct {
	alertsOnly, host            bool
	intel, exceptions, services string
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("mini-edr: ")
	var o options
	flag.BoolVar(&o.alertsOnly, "alerts-only", false, "print alerts but not every event")
	flag.BoolVar(&o.host, "host", false, "also watch programs outside containers (experimental)")
	flag.StringVar(&o.intel, "intel", "/intel", "`folder` with IP lists from intel/update.py, or empty for none")
	flag.StringVar(&o.exceptions, "exceptions", "", "YAML `file` with known false alarms")
	flag.StringVar(&o.services, "services", "", "more program `names` to treat as services, separated by commas")
	show := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if *show {
		fmt.Println("mini-edr", version, "with Sigma rules", strings.TrimSpace(sigmaCommit))
		return
	}
	if err := run(o, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func newEngine(o options) (*Engine, error) {
	sigma, err := LoadSigma()
	if err != nil {
		return nil, err
	}
	intel, err := LoadIntel(o.intel)
	if err != nil {
		return nil, err
	}
	g := NewEngine(sigma, intel)
	g.containersOnly = !o.host
	for _, name := range strings.Split(o.services, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if strings.Contains(name, "/") {
			log.Printf("warning: -services wants the name of a program without its folder, not %q", name)
		}
		g.tree.services[name] = true
	}
	if g.exceptions, err = LoadExceptions(o.exceptions); err != nil {
		return nil, err
	}
	for _, x := range g.exceptions {
		if !isOwnRule(x.Rule) && !sigma.Has(x.Rule) {
			log.Printf("warning: %s: there is no rule %q", o.exceptions, x.Rule)
		}
	}
	return g, nil
}

func run(o options, stdout io.Writer) error {
	engine, err := newEngine(o)
	if err != nil {
		return err
	}
	coll, hooks, disabled, err := load()
	if err != nil {
		return err
	}
	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		return err
	}
	// Nothing is closed: the kernel detaches the programs when this process has ended. Doing it
	// here, one after the other, can take longer than a container gets to stop.
	var links []link.Link
	for _, h := range hooks {
		l, err := h.attach(coll.Programs[h.program()])
		if err != nil {
			return fmt.Errorf("attach %s: %w", h.program(), err)
		}
		links = append(links, l)
	}
	defer runtime.KeepAlive(links) // otherwise the garbage collector closes them
	// Attached first, scanned second: anything started meanwhile waits in the ring buffer.
	if err := seed(engine.tree, coll); err != nil {
		return fmt.Errorf("list running processes: %w", err)
	}
	if !o.host && !engine.tree.hasContainers() {
		log.Print("warning: no containers found. They are recognised by the name of their cgroup; use -host to watch everything")
	}

	sig, stop := make(chan os.Signal, 1), make(chan struct{}, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		stop <- struct{}{}
		time.Sleep(5 * time.Second)
		log.Fatal("stopped without the last events: nobody reads the output")
	}()

	out := NewOutput(stdout, hostName())
	if err := out.setBootTime(); err != nil {
		return err
	}
	started := time.Now()
	ready := &Ready{Schema: schema, Version: version, Kernel: kernelRelease(), Rules: engine.sigma.Len(), Skipped: engine.sigma.skipped,
		Commit: strings.TrimSpace(sigmaCommit), Intel: engine.intel.Len(), Exceptions: len(engine.exceptions), Services: slices.Sorted(maps.Keys(engine.tree.services)), Disabled: disabled}
	if err := out.write(record{Type: "ready", Ready: ready}, started); err != nil {
		return err
	}
	if err := out.w.Flush(); err != nil {
		return err
	}

	var raw ringbuf.Record
	var stats Stats
	report := func() error {
		stats.Suppressed, stats.Repeated, stats.Limited = engine.suppressed, engine.repeated, engine.limited
		stats.Processes, stats.Uptime = len(engine.tree.procs), int(time.Since(started).Seconds())
		s := stats
		if err := out.write(record{Type: "stats", Stats: &s}, time.Now()); err != nil {
			return err
		}
		return out.w.Flush()
	}
	reported, checked, stopping := started, started, time.Time{}
	var reportedLost uint64
	for {
		now := time.Now()
		if now.Sub(checked) >= time.Second {
			checked = now
			if err := out.setBootTime(); err != nil { // the clock may have been set
				return err
			}
			if err := stats.readLost(coll); err != nil {
				return err
			}
			// A flood of losses is reported every 30 seconds, not each time.
			if since := now.Sub(reported); since >= time.Minute || stats.Lost > reportedLost && (reportedLost == 0 || since >= 30*time.Second) {
				if err := report(); err != nil {
					return fmt.Errorf("write output: %w", err)
				}
				reported, reportedLost = now, stats.Lost
			}
		}
		select {
		case <-stop:
			stopping = now
		default:
		}
		// File events do not wake the reader, so look for them five times a second.
		rd.SetDeadline(now.Add(200 * time.Millisecond))
		if !stopping.IsZero() { // take what is there, but not for ever
			rd.SetDeadline(now)
			if now.Sub(stopping) > 500*time.Millisecond {
				break
			}
		}
		if err := rd.ReadInto(&raw); errors.Is(err, os.ErrDeadlineExceeded) {
			if !stopping.IsZero() {
				break
			}
			continue
		} else if err != nil {
			return err
		}
		stats.Events++
		e, err := decode(raw.RawSample)
		if err != nil {
			return err // the kernel side and events.go do not fit together
		}
		p, alerts := engine.Handle(e)
		if p != nil && (o.host || p.Container != "") {
			stats.Alerts += uint64(len(alerts))
			if err := out.event(p, e, alerts, o.alertsOnly); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
		}
		if raw.Remaining == 0 || len(alerts) > 0 {
			if err := out.w.Flush(); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
		}
	}
	if err := stats.readLost(coll); err != nil {
		return err
	}
	return report()
}

// hook is a kernel function or tracepoint, and the eBPF program for it.
type hook struct {
	name, function string // no function: a tracepoint
	kprobe         bool   // use the kprobe instead of the fentry program
}

func (h hook) program() string {
	if h.kprobe {
		return "kp_" + h.name
	}
	return "on_" + h.name
}

func (h hook) attach(p *ebpf.Program) (link.Link, error) {
	if h.kprobe {
		l, err := link.Kprobe(h.function, p, nil)
		if errors.Is(err, os.ErrPermission) {
			err = fmt.Errorf("on ARM64, Debian before Linux 6.4 and Ubuntu 22.04 before kernel 5.15.0-170 also need CAP_SYS_ADMIN, or the setting kernel.perf_event_paranoid=2 on the host: %w", err)
		}
		return l, err
	}
	return link.AttachTracing(link.TracingOptions{Program: p})
}

// needed are the hooks that every supported kernel has.
var needed = []hook{{name: "fork"}, {name: "exec"}, {name: "exit"}, {name: "file_open", function: "security_file_open"},
	{name: "connect", function: "security_socket_connect"}, {name: "trace", function: "security_ptrace_access_check"}, {name: "socket", function: "security_socket_create"}}

var optional = []hook{{name: "rename", function: "security_path_rename"}, {name: "link", function: "security_path_link"},
	{name: "unlink", function: "security_path_unlink"}, {name: "truncate", function: "security_path_truncate"}, {name: "truncate_open", function: "security_file_truncate"},
	{name: "chmod", function: "security_path_chmod"}, {name: "symlink", function: "security_path_symlink"}, {name: "fastopen", function: "__inet_stream_connect"}}

// hasFentry tries whether eBPF programs can be attached to kernel functions directly. Not on
// ARM64 before Linux 6.4, and not if the kernel was built without the function tracer.
func hasFentry() bool {
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, AttachTo: "security_socket_create",
		License: "Dual MIT/GPL", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		return false
	}
	defer p.Close()
	l, err := link.AttachTracing(link.TracingOptions{Program: p})
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// hasHelper tells whether the kernel has a function for eBPF programs, by its name in enum bpf_func_id.
func hasHelper(kernel *btf.Spec, name string) bool {
	var ids *btf.Enum
	return kernel.TypeByName("bpf_func_id", &ids) == nil &&
		slices.ContainsFunc(ids.Values, func(v btf.EnumValue) bool { return v.Name == "BPF_FUNC_"+name })
}

// load puts the eBPF programs into the kernel. It returns the hooks to attach them to,
// and the events that this kernel cannot report.
func load() (coll *ebpf.Collection, hooks []hook, disabled []string, err error) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("no type information (BTF) for this kernel, see /sys/kernel/btf/vmlinux: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return nil, nil, nil, err
	}
	// Before Linux 5.11 the buffer counts as locked memory. compose.yaml raises that limit; without it, this needs CAP_SYS_RESOURCE.
	limited := rlimit.RemoveMemlock()

	hooks = slices.Clone(needed)
	for _, h := range optional {
		var fn *btf.Func
		if kernel.TypeByName(h.function, &fn) == nil {
			hooks = append(hooks, h)
		} else if h.name != "truncate_open" && h.name != "fastopen" { // before Linux 6.2 truncate sees both; a kernel without TCP/IP needs none
			disabled = append(disabled, h.name)
		}
	}
	if disabled != nil {
		log.Printf("warning: this kernel was built without CONFIG_SECURITY_PATH, so there are no %s events: EDR-010, EDR-018 and EDR-029 are off, EDR-017 misses deleted and most emptied files, and EDR-004 to 006 miss renamed files",
			strings.Join(disabled, ", "))
	}
	list := "list_tasks"
	if !hasHelper(kernel, "copy_from_user_task") {
		list = "list_tasks_old"
	}
	wanted, kprobes := map[string]bool{list: true}, !hasFentry()
	for i := range hooks {
		hooks[i].kprobe = kprobes && hooks[i].function != ""
		wanted[hooks[i].program()] = true
	}
	maps.DeleteFunc(spec.Programs, func(name string, _ *ebpf.ProgramSpec) bool { return !wanted[name] })

	coll, err = ebpf.NewCollection(spec)
	var ve *ebpf.VerifierError
	switch {
	case errors.As(err, &ve): // first, because a refused program can also be reported as a missing permission
		log.Printf("%+v", ve)
		return nil, nil, nil, fmt.Errorf("kernel %s does not accept the eBPF programs; Linux 5.8 or newer is needed, or the kernel of RHEL 8.10: %w", kernelRelease(), err)
	case errors.Is(err, os.ErrPermission):
		hint := "the capabilities CAP_BPF and CAP_PERFMON are needed, or root. Docker before 23.0 allows eBPF only with CAP_SYS_ADMIN"
		var memory *btf.Struct // only in kernels that count it as locked
		if limited != nil && kernel.TypeByName("bpf_map_memory", &memory) == nil {
			hint += ". This kernel also needs an unlimited RLIMIT_MEMLOCK"
		}
		return nil, nil, nil, fmt.Errorf("%s: %w", hint, err)
	case err != nil:
		return nil, nil, nil, fmt.Errorf("load the eBPF programs into kernel %s: %w", kernelRelease(), err)
	}
	if kprobes { // not earlier, because without the needed rights hasFentry cannot tell
		log.Print("this kernel has no fentry for this CPU. Using kprobes instead, which cost more")
	}
	watched := map[string]uint8{}
	for _, n := range secretNames {
		watched[n] |= 1
	}
	for _, n := range logNames {
		watched[n] |= 2
	}
	for n, what := range watched {
		var k [32]byte
		copy(k[:31], n) // the kernel side compares 31 characters and a zero
		if err := coll.Maps["watched"].Put(k, what); err != nil {
			coll.Close()
			return nil, nil, nil, err
		}
	}
	return coll, hooks, disabled, nil
}

// readLost asks how many events found no place in the buffer.
func (s *Stats) readLost(coll *ebpf.Collection) error {
	s.Skipped = 0
	for _, p := range coll.Programs {
		ps, err := p.Stats()
		if err != nil {
			return err
		}
		s.Skipped += ps.RecursionMisses
	}
	s.Lost, s.LostByKind = 0, nil
	for i, name := range []string{"process", "file", "connect"} {
		var n uint64
		if err := coll.Maps["lost"].Lookup(uint32(i), &n); err != nil {
			return err
		}
		if n > 0 {
			if s.LostByKind == nil {
				s.LostByKind = map[string]uint64{}
			}
			s.LostByKind[name] = n
			s.Lost += n
		}
	}
	return nil
}

func hostName() string {
	if n := os.Getenv("NODE_NAME"); n != "" { // usual in Kubernetes
		return n
	}
	n, _ := os.Hostname()
	return n
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}

func (o *Output) setBootTime() error {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return err
	}
	boot := time.Now().Add(-time.Duration(ts.Nano()))
	if boot.Sub(o.boot).Abs() > 10*time.Millisecond { // less is only the time between the two calls
		o.boot = boot
	}
	return nil
}

// seed reads the list of running processes from the eBPF iterator.
func seed(t *Tree, coll *ebpf.Collection) error {
	prog, fromProc := coll.Programs["list_tasks"], false
	if prog == nil {
		prog, fromProc = coll.Programs["list_tasks_old"], true
		if ns, _ := os.Readlink("/proc/self/ns/pid"); ns != "pid:[4026531836]" { // the number of the first one is fixed
			log.Print("warning: the arguments of the programs that already run are not known. On this kernel, that needs the PID namespace of the host")
			fromProc = false
		} else if _, err := os.ReadFile("/proc/1/cmdline"); err != nil {
			log.Printf("warning: the arguments of some programs that already run are not known, because /proc hides them (option hidepid): %v", err)
		}
	}
	it, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		return err
	}
	defer it.Close()
	r, err := it.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	var running []Event
	for ; len(data) >= execSize; data = data[execSize:] {
		e, err := decode(data[:execSize])
		if err != nil {
			return err
		}
		if fromProc {
			e.Args, e.Truncated = procArgs("/proc", e.PID, e.Start)
		}
		running = append(running, e)
	}
	t.Seed(running)
	return nil
}

// procArgs reads the arguments of a running process, if the PID still belongs to the one that
// was created at start, in nanoseconds since boot.
func procArgs(proc string, pid uint32, start uint64) (args []string, truncated bool) {
	dir := fmt.Sprintf("%s/%d/", proc, pid)
	f, err := os.Open(dir + "cmdline")
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 2049))
	stat, err2 := os.ReadFile(dir + "stat")
	// Field 22 is the start in hundredths of a second. The name in field 2 can contain anything, so count from its end.
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if err != nil || err2 != nil || len(fields) < 20 {
		return nil, false
	}
	if ticks, err := strconv.ParseUint(fields[19], 10, 64); err != nil || ticks != start/1e7 {
		return nil, false
	}
	if len(b) > 2048 {
		return splitArgs(b[:2048]), true
	}
	return splitArgs(b), false
}

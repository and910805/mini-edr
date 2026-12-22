package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func in(e Event, container string) Event { e.Cgroup = strings.Repeat(container, 64); return e }

func own(alerts []Alert) (out []string) {
	for _, a := range alerts {
		if a.Author == "" {
			out = append(out, a.Rule+" "+a.Severity)
		}
	}
	return out
}

// Two containers with the same programs and paths must not influence each other.
func TestContainersAreSeparate(t *testing.T) {
	sigma, _ := LoadSigma()
	g := NewEngine(sigma, &Intel{})
	g.containersOnly = true
	handle := func(events ...Event) (out []string) {
		for _, e := range events {
			_, a := g.Handle(e)
			out = append(out, own(a)...)
		}
		return out
	}
	expect := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	handle(in(exec(10, 1, "/usr/bin/node", "node", "s.js"), "a"), in(exec(20, 1, "/usr/bin/node", "node", "s.js"), "b"))
	expect("command in a", handle(fork(11, 10), in(exec(11, 10, "/bin/sh", "sh", "-c", "x"), "a")), "EDR-001 low")
	expect("same command in b", handle(fork(21, 20), in(exec(21, 20, "/bin/sh", "sh", "-c", "x"), "b")), "EDR-001 low")
	expect("same command again in a", handle(fork(12, 10), in(exec(12, 10, "/bin/sh", "sh", "-c", "x"), "a")))
	expect("file in a", handle(write(10, 5, "/etc/passwd")), "EDR-004 high")
	expect("same file in b", handle(write(20, 6, "/etc/passwd")), "EDR-004 high")
	handle(write(10, 7, "/srv/x"))
	expect("file of the same name in b", handle(fork(22, 20), in(exec(22, 20, "/srv/x", "x"), "b"), in(exec(22, 20, "/bin/sh", "sh", "/srv/x"), "b")), "EDR-001 low")
	expect("its first command", handle(fork(23, 20), in(exec(23, 20, "/usr/bin/id", "id"), "b")), "EDR-003 medium")
	expect("three crashes in two containers", handle(crash(11, 11), crash(12, 11), crash(21, 11)), "EDR-011 medium", "EDR-011 medium", "EDR-011 medium")

	// A service of the host that starts a container, like a CI runner written in Python.
	handle(exec(30, 1, "/usr/bin/python3", "python3", "runner.py"), fork(31, 30))
	p, a := g.Handle(in(exec(31, 30, "/bin/sh", "sh", "-c", "x"), "c"))
	expect("container started by a service of the host", own(a))
	if p.Origin != "" || p.Chain() != "sh" {
		t.Errorf("origin %q, chain %q", p.Origin, p.Chain())
	}
	expect("program on the host", handle(fork(32, 30), exec(32, 30, "/usr/bin/id", "id")))
}

func TestMemoryAndCrashes(t *testing.T) {
	sigma, _ := LoadSigma()
	service := func() (*Engine, func(...Event) []string) {
		g := NewEngine(sigma, &Intel{})
		g.Handle(exec(10, 1, "/usr/bin/node", "node", "s.js"))
		return g, func(events ...Event) (out []string) {
			for _, e := range events {
				_, a := g.Handle(e)
				out = append(out, own(a)...)
			}
			return out
		}
	}
	for _, tt := range []struct {
		name   string
		events []Event
		want   []string
	}{
		{"tool started through a shell connects", []Event{fork(11, 10), exec(11, 10, "/bin/sh", "sh", "-c", "x"), fork(12, 11), exec(12, 11, "/usr/bin/wget", "wget"),
			connect(12, "203.0.113.5:80"), connect(12, "127.0.0.1:80")}, []string{"EDR-001 low", "EDR-008 medium"}},
		{"new file opened for reading and writing", []Event{{Type: evFile, PID: 10, Path: "/root/.netrc", Read: true, Created: true}}, nil},
		{"existing file in /tmp", []Event{{Type: evFile, PID: 10, Path: "/tmp/x"}}, nil},
		{"other metadata services", []Event{connect(10, "169.254.170.2:80"), connect(10, "100.100.100.200:80"), connect(10, "[fd00:ec2::254]:80")},
			[]string{"EDR-014 medium", "EDR-014 medium", "EDR-014 medium"}},
	} {
		_, handle := service()
		if got := handle(tt.events...); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}

	g, handle := service()
	now := time.Now()
	g.now = func() time.Time { return now }
	for i := range uint32(3) { // crashes far apart
		now = now.Add(2 * time.Minute)
		if got := handle(fork(50+i, 10), crash(50+i, 6)); !slices.Equal(got, []string{"EDR-011 medium"}) {
			t.Errorf("crash %d: %q", i, got)
		}
	}
	for i := range uint32(60000) { // ended programs must leave the memory
		handle(fork(1000+i, 10), exec(1000+i, 10, "/bin/x", "x", string(rune(i))), Event{Type: evExit, PID: 1000 + i})
	}
	if n := len(g.tree.procs); n != 1 {
		t.Errorf("%d processes remembered", n)
	}
	g.tree.Apply(fork(9, 10))
	for range 1000 {
		g.tree.Apply(exec(9, 10, "/bin/x", "x"))
	}
	n := 0
	for q := g.tree.procs[9]; q != nil; q = q.parent {
		n++
	}
	if n > maxDepth+1 {
		t.Errorf("a chain of %d programs is kept", n)
	}
}

// The PID is used again by another process within a minute.
func TestPIDUsedAgain(t *testing.T) {
	sigma, _ := LoadSigma()
	g := NewEngine(sigma, &Intel{})
	for i, c := range []string{"a", "b"} {
		e := in(exec(10, 1, "/usr/bin/node", "node", "s.js"), c)
		e.Start = uint64(i + 1)
		g.Handle(e)
		if _, a := g.Handle(write(10, uint64(i+1), "/etc/passwd")); !slices.Equal(own(a), []string{"EDR-004 high"}) {
			t.Errorf("container %s: %q", c, own(a))
		}
	}
}

func TestOutputOfEveryType(t *testing.T) {
	tree := NewTree()
	seeded := in(Event{Type: evRunning, PID: 10, PPID: 1, File: "node", Args: []string{"node"}}, "a")
	tree.Seed([]Event{seeded})
	p := tree.procs[10]
	for _, tt := range []struct {
		e    Event
		want string
	}{
		{write(10, 5, "/srv/a"), `"type":"file" "path":"/srv/a" "created":true "exe":"node"`},
		{rename(10, 5, "/srv/a", "/srv/b"), `"type":"rename" "path":"/srv/b" "from":"/srv/a"`},
		{read(10, "/etc/shadow"), `"type":"read" "path":"/etc/shadow"`},
		{crash(10, 11), `"type":"crash" "signal":"SIGSEGV"`},
		{connect(10, "203.0.113.5:443"), `"type":"connect" "dest":"203.0.113.5:443" "proto":"tcp"`},
		{Event{Type: evConnect, PID: 10, UDP: true, Dest: netip.MustParseAddrPort("[2001:db8::1]:53")}, `"dest":"[2001:db8::1]:53" "proto":"udp"`},
	} {
		var b strings.Builder
		o := NewOutput(&b, "h")
		if err := o.event(p, tt.e, nil, true); err != nil || o.w.Flush() != nil || b.Len() > 0 {
			t.Errorf("-alerts-only printed %q, %v", b.String(), err)
		}
		if err := o.event(p, tt.e, nil, false); err != nil || o.w.Flush() != nil {
			t.Fatal(err)
		}
		for _, w := range strings.Fields(tt.want) {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s is missing in %s", w, b.String())
			}
		}
	}
}

func TestDecodeIPv4(t *testing.T) {
	b := make([]byte, connectSize)
	b[0], b[hdrSize] = evConnect, 2 // UDP
	copy(b[hdrSize+4:], []byte{2, 0, 0x01, 0xbb, 198, 51, 100, 7})
	if e, err := decode(b); err != nil || !e.UDP || e.Dest.String() != "198.51.100.7:443" {
		t.Errorf("got %v, %v", e, err)
	}
}

func TestIntelPriority(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("a.txt", "# name: A\n# severity: high\n198.51.100.7/24\n203.0.113.5\n")
	put("b.txt", "# name: B\n# severity: medium\n198.51.100.7\n203.0.113.5\n")
	intel, err := LoadIntel(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"198.51.100.7", "203.0.113.5", "198.51.100.9"} {
		if f := intel.Lookup(netip.MustParseAddr(a)); f == nil || f.Name != "A" || f.Severity != "high" {
			t.Errorf("%s: %+v", a, f)
		}
	}
	put("c.txt", "# severity: critical\n203.0.113.6\n")
	if _, err := LoadIntel(dir); err == nil {
		t.Error("a wrong severity was accepted")
	}
}

func TestExceptionConditions(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.yaml")
	os.WriteFile(f, []byte("- {rule: EDR-014, why: x, chain: 'node', dest: '169\\.254\\.169\\.254:80'}\n"), 0o600)
	list, err := LoadExceptions(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		chain []string
		dest  string
		want  bool
	}{{[]string{"node"}, "169.254.169.254:80", true}, {[]string{"node"}, "169.254.169.254:8080", false}, {[]string{"node"}, "169.254.170.2:80", false},
		{[]string{"node", "curl"}, "169.254.169.254:80", false}} {
		if got := list[0].matches(Alert{Rule: "EDR-014"}, start(NewTree(), tt.chain...), connect(1, tt.dest)); got != tt.want {
			t.Errorf("%s %s: %v", tt.chain, tt.dest, got)
		}
	}
}

func TestEngineOptions(t *testing.T) {
	g, err := newEngine(options{services: "myapp, other", intel: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !g.containersOnly {
		t.Error("the host is watched without -host")
	}
	for _, name := range []string{"myapp", "other"} {
		if !start(g.tree, name).Service {
			t.Errorf("-services: %s is no service", name)
		}
	}
	if _, err := newEngine(options{exceptions: "missing.yaml"}); err == nil {
		t.Error("a missing file with exceptions was accepted")
	}
}

func TestAttackOfHardLink(t *testing.T) {
	if got := attack("EDR-012", &Proc{Image: "node"}, rename(1, 1, "/etc/shadow", "/srv/a")); !slices.Equal(got, []string{"T1003.008"}) {
		t.Errorf("%q", got)
	}
}

// Containers come and go. Files of a running one stay known, those of ended ones do not:
// the inode numbers are used again.
func TestEndedContainers(t *testing.T) {
	sigma, _ := LoadSigma()
	g := NewEngine(sigma, &Intel{})
	service := func(pid, container int) Event {
		e := exec(uint32(pid), 1, "/usr/bin/node", "node", "s.js")
		e.Cgroup = fmt.Sprintf("%012x", container) + strings.Repeat("0", 52)
		return e
	}
	g.Handle(service(10, 1))
	g.Handle(write(10, 1, "/srv/a"))
	for i := range 1000 {
		g.Handle(service(1000+i, 1000+i))
		g.Handle(write(uint32(1000+i), uint64(1000+i), "/srv/a"))
		g.Handle(Event{Type: evExit, PID: uint32(1000 + i)})
	}
	g.Handle(service(9000, 9000))
	if len(g.order) != 1 || len(g.byID) != 1 || len(g.byPath) != 1 {
		t.Errorf("%d containers, %d files, %d names are kept", len(g.order), len(g.byID), len(g.byPath))
	}
	tool := in(exec(9001, 9000, "/opt/tool", "tool"), "f") // from an image, with an old inode number
	tool.ID = FileID{1, 1000}
	g.Handle(fork(9001, 9000))
	if _, a := g.Handle(tool); len(own(a)) > 0 {
		t.Errorf("a program of a new container: %q", own(a))
	}
	g.Handle(fork(11, 10))
	if _, a := g.Handle(exec(11, 10, "/srv/a", "a")); !slices.Equal(own(a), []string{"EDR-006 high"}) {
		t.Errorf("the file of the running container: %q", own(a))
	}

	g = NewEngine(sigma, &Intel{}) // many running containers with many files
	for c := range 30 {
		g.Handle(service(10+c, c+1))
		for i := range maxWritten {
			g.Handle(write(uint32(10+c), uint64(c*maxWritten+i+1), fmt.Sprint("/srv/", i)))
		}
	}
	if len(g.byID) > maxFiles || len(g.byID) < maxFiles/2 || len(g.byID) != len(g.byPath) {
		t.Errorf("%d files and %d names remembered", len(g.byID), len(g.byPath))
	}
}

// A file that is written again and again must stay known when its first entry is dropped.
func TestFileWrittenAgain(t *testing.T) {
	sigma, _ := LoadSigma()
	g := NewEngine(sigma, &Intel{})
	g.Handle(exec(10, 1, "/usr/bin/node", "node", "s.js"))
	g.Handle(write(10, 1, "/srv/job"))
	for i := range uint64(maxWritten + 5) {
		g.Handle(write(10, 100+i, fmt.Sprint("/srv/", i)))
		if i == maxWritten-100 {
			g.Handle(write(10, 2, "/srv/job.tmp"))
			g.Handle(rename(10, 2, "/srv/job.tmp", "/srv/job"))
			delete(g.byPath, containerPath{"", "/srv/job"}) // the name belongs to the new file
			g.moved(g.tree.procs[10], rename(10, 2, "/srv/job.tmp", "/srv/job"))
		}
	}
	g.Handle(fork(11, 10))
	if _, a := g.Handle(exec(11, 10, "/bin/sh", "sh", "/srv/job")); !slices.Contains(own(a), "EDR-006 medium") {
		t.Errorf("got %q", own(a))
	}
}

// A flood of alerts of one kind is cut, but hides neither other alerts nor other containers.
func TestFloodOfAlerts(t *testing.T) {
	sigma, _ := LoadSigma()
	g := NewEngine(sigma, &Intel{})
	now := time.Now()
	g.now = func() time.Time { return now }
	g.Handle(in(exec(10, 1, "/usr/bin/node", "node", "s.js"), "a"))
	g.Handle(in(exec(20, 1, "/usr/bin/node", "node", "s.js"), "b"))
	raised := 0
	for i := range 1000 {
		_, a := g.Handle(write(10, uint64(i), fmt.Sprint("/etc/cron.d/", i)))
		raised += len(own(a))
	}
	if raised != maxAlerts || g.limited == 0 {
		t.Errorf("%d alerts, %d dropped", raised, g.limited)
	}
	for _, e := range []Event{write(10, 5000, "/root/.ssh/authorized_keys"), write(20, 5001, "/etc/cron.d/x")} {
		if _, a := g.Handle(e); !slices.Equal(own(a), []string{"EDR-004 high"}) {
			t.Errorf("%s: %q", e.Path, own(a))
		}
	}
	now = now.Add(time.Minute)
	if _, a := g.Handle(write(10, 6000, "/etc/cron.d/later")); len(own(a)) != 1 {
		t.Errorf("a minute later: %q", own(a))
	}
}

// The kinds of events that the first version did not have, and rules that need several events.
func TestMoreEvents(t *testing.T) {
	sigma, _ := LoadSigma()
	sh := []Event{fork(11, 10), exec(11, 10, "/bin/sh", "sh", "-c", "x")}
	tool := func(args ...string) []Event { return []Event{fork(12, 10), exec(12, 10, "/usr/bin/"+args[0], args...)} }
	remove := func(pid uint32, path string) Event { return Event{Type: evDelete, PID: pid, Path: path} }
	link := func(pid uint32, path, to string) Event { return Event{Type: evSymlink, PID: pid, Path: path, From: to} }
	empty := func(pid uint32, path string) Event { return Event{Type: evFile, PID: pid, Path: path, Emptied: true} }
	script := func(name string, args ...string) []Event {
		return append([]Event{write(10, 5, name)}, tool(args...)...)
	}
	for _, tt := range []struct {
		name   string
		events []Event
		want   []string
	}{
		{"link to the password file", []Event{link(10, "/srv/up/x", "/etc/passwd")}, []string{"EDR-029 medium"}},
		{"link to a system folder, by an installation", []Event{fork(12, 10), exec(12, 10, "/usr/bin/node", "node", "/usr/bin/npm", "i"), link(12, "/srv/x", "/etc")}, []string{"EDR-029 medium"}},
		{"link of an installation", []Event{fork(12, 10), exec(12, 10, "/usr/bin/node", "node", "/usr/bin/npm", "i"), link(12, "/srv/node_modules/.bin/x", "/srv/node_modules/x/cli.js")}, nil},
		{"link in place of a login file", []Event{link(10, "/root/.ssh/authorized_keys", "/srv/x")}, []string{"EDR-004 high"}},
		{"link in place of a program", []Event{link(10, "/usr/bin/ls", "/srv/x")}, []string{"EDR-004 high"}},
		{"link in place of a setting", []Event{link(10, "/etc/ssh/sshd_config", "/srv/x")}, []string{"EDR-004 medium"}},
		{"link that a web server runs", []Event{link(10, "/var/www/html/x.php", "/srv/x")}, []string{"EDR-005 medium"}},
		{"link of a library in a build", []Event{link(10, "/srv/build/libx.so", "/srv/build/libx.so.1")}, nil},
		{"link to a name that is too long", []Event{link(10, "/srv/x", "")}, []string{"EDR-029 medium"}},
		{"link of a release", []Event{link(10, "/srv/current", "/srv/releases/7")}, nil},
		{"link of an administrator", []Event{exec(20, 1, "/bin/ln", "ln"), link(20, "/srv/x", "/etc/shadow")}, nil},
		{"history deleted", []Event{remove(10, "/root/.bash_history")}, []string{"EDR-017 high"}},
		{"history emptied", append(slices.Clone(sh), empty(11, "/root/.bash_history")), []string{"EDR-001 low", "EDR-017 high"}},
		{"history renamed", []Event{rename(10, 5, "/root/.zsh_history", "/tmp/x")}, []string{"EDR-012 medium", "EDR-017 high"}},
		{"a shell for a person shortens its history", []Event{exec(20, 1, "/bin/bash", "bash"), empty(20, "/root/.bash_history")}, nil},
		{"history emptied while it is opened", append(slices.Clone(sh), empty(11, "/root/.bash_history"), Event{Type: evFile, PID: 11, Path: "/root/.bash_history", Emptied: true, ByCall: true}),
			[]string{"EDR-001 low", "EDR-017 high"}},
		{"history of a Python prompt", []Event{exec(20, 1, "/usr/bin/python3", "python3"), read(20, "/root/.python_history"), empty(20, "/root/.python_history")}, nil},
		{"password file of a web server", []Event{exec(20, 1, "/usr/sbin/nginx", "nginx"), read(20, "/etc/nginx/.htpasswd")}, nil},
		{"password file of a web server, read by another program", append(tool("cat", "x"), read(12, "/etc/nginx/.htpasswd")), []string{"EDR-012 medium"}},
		{"system log deleted", []Event{remove(10, "/var/log/auth.log")}, []string{"EDR-017 high"}},
		{"system log written", []Event{{Type: evFile, PID: 10, Path: "/var/log/auth.log"}}, nil},
		{"service rotates its own log", []Event{remove(10, "/var/log/nginx/access.log")}, nil},
		{"log deleted by a program of the service", append(tool("rm", "x"), remove(12, "/var/log/nginx/access.log")), []string{"EDR-017 medium"}},
		{"logrotate, not started by a service", []Event{exec(20, 1, "/usr/sbin/logrotate", "logrotate"), remove(20, "/var/log/syslog")}, nil},
		{"setuid", append(tool("chmod", "u+s", "/srv/x"), Event{Type: evChmod, PID: 12, Path: "/srv/x", Mode: 0o4755}), []string{"EDR-018 high"}},
		{"setuid by an installation", []Event{fork(12, 10), exec(12, 10, "/usr/bin/node", "node", "/usr/bin/npm", "i"), {Type: evChmod, PID: 12, Path: "/srv/x", Mode: 0o4755}}, nil},
		{"memory of another process", []Event{{Type: evTrace, PID: 10, Target: 1}}, []string{"EDR-019 high"}},
		{"debugger", append(tool("gdb", "-p", "1"), Event{Type: evTrace, PID: 12, Target: 1}), []string{"EDR-019 medium"}},
		{"debugger of an operator", []Event{exec(20, 1, "/usr/bin/strace", "strace"), {Type: evTrace, PID: 20, Target: 10}}, nil},
		{"packet socket", []Event{{Type: evSocket, PID: 10, Family: 17}}, []string{"EDR-020 medium"}},
		{"raw socket", []Event{{Type: evSocket, PID: 10, Family: 2, Proto: 6}}, []string{"EDR-020 medium"}},
		{"ping", append(tool("ping", "h"), Event{Type: evSocket, PID: 12, Family: 2, Proto: 1}), nil},
		{"health check with ICMP", []Event{{Type: evSocket, PID: 10, Family: 2, Proto: 1}}, nil},
		{"kernel setting, host /proc mounted elsewhere", []Event{in(exec(10, 1, "/usr/bin/node", "node"), "a"), write(10, 5, "/host/proc/sys/kernel/core_pattern"),
			write(10, 6, "/proc/sysrq-trigger")}, []string{"EDR-016 high", "EDR-016 high"}},
		{"memory of the kernel", []Event{read(10, "/proc/kcore")}, []string{"EDR-012 high"}},
		{"service reads its own settings", []Event{read(10, "/app/.env"), read(10, "/var/www/html/wp-config.php")}, nil},
		{"program of a service reads them", append(tool("cat", "/app/.env"), read(12, "/app/.env")), []string{"EDR-012 medium"}},
		{"ps", append(tool("ps", "aux"), read(12, "/proc/1/environ")), nil},
		{"ps with environment", append(tool("ps", "eww"), read(12, "/proc/1/environ")), []string{"EDR-012 medium"}},
		{"settings and devices", []Event{write(10, 5, "/etc/resolv.conf"), write(10, 6, "/dev/x"), write(10, 7, "/dev/shm/x"), write(10, 8, "/etc/periodic/15min/x")},
			[]string{"EDR-004 medium", "EDR-004 medium", "EDR-007 low", "EDR-004 high"}},
		{"installation by the package manager of the system", append(tool("apt-get", "install", "-y", "git"), fork(13, 12), exec(13, 12, "/usr/bin/dpkg", "dpkg", "--unpack", "git.deb"),
			write(13, 5, "/usr/bin/git.dpkg-new"), rename(13, 5, "/usr/bin/git.dpkg-new", "/usr/bin/git"), write(13, 6, "/var/lib/dpkg/status-new"), link(13, "/usr/bin/git-x", "git"), write(13, 7, "/etc/cron.d/x")),
			[]string{"EDR-022 medium", "EDR-004 high"}},
		{"unpacks a package", append(tool("dpkg", "-x", "a.deb", "/"), write(12, 5, "/usr/bin/x")), []string{"EDR-022 low", "EDR-004 high"}},
		{"page in a cache folder", []Event{write(10, 5, "/var/www/html/.cache/x.php"), write(10, 6, "/root/.cache/x.py")}, []string{"EDR-005 medium", "EDR-005 low"}},
		{"file moved to /etc", []Event{rename(10, 5, "/srv/x", "/etc/nginx/conf.d/x.conf"), rename(10, 6, "/etc/nginx/sedAb1", "/etc/nginx/nginx.conf")}, []string{"EDR-004 medium", "EDR-004 low"}},
		{"compiled Python modules", []Event{fork(12, 10), exec(12, 10, "/usr/bin/python3.13", "python3.13"), write(12, 5, "/usr/lib/python3/__pycache__/a.cpython-313.pyc.281")}, nil},
		{"PHP compiles a page after an upload", []Event{write(10, 5, "/tmp/phpAb12Cd"), write(10, 6, "/srv/cache/x.php")}, []string{"EDR-007 low", "EDR-005 medium"}},
		{"DNS server of Google Cloud", []Event{connect(10, "169.254.169.254:53")}, nil},
		{"looking around", slices.Concat(tool("ps"), tool("hostname"), tool("w"), tool("df"), tool("df"), tool("lsblk"), tool("free")), []string{"EDR-028 medium"}},
		{"asks twice for the same", slices.Concat(tool("ps"), tool("df"), tool("ps"), tool("df"), tool("ps", "x"), tool("df", "/")), nil},

		{"written script with an argument that looks like -c", script("/srv/p", "sh", "/srv/p", "-c", "x"), []string{"EDR-001 low", "EDR-006 medium"}},
		{"written script after an option with a value", script("/srv/p", "bash", "-o", "pipefail", "/srv/p"), []string{"EDR-001 low", "EDR-006 medium"}},
		{"written script for Python", script("/srv/p", "python3", "-W", "ignore", "/srv/p"), []string{"EDR-006 medium"}},
		{"written script for busybox", script("/srv/p", "busybox", "sh", "/srv/p"), []string{"EDR-001 low", "EDR-006 medium"}},
		{"written script for python3 -O", script("/srv/p", "python3", "-O", "/srv/p"), []string{"EDR-006 medium"}},
		{"written script for perl -W", script("/srv/p", "perl", "-W", "/srv/p"), []string{"EDR-006 medium"}},
		{"written script for php -d", script("/srv/p", "php", "-d", "a=b", "/srv/p"), []string{"EDR-006 medium"}},
		{"written script after +O", script("/srv/p", "bash", "+O", "extglob", "/srv/p"), []string{"EDR-001 low", "EDR-006 medium"}},
		{"written script after set options", script("/srv/p", "sh", "+x", "/srv/p"), []string{"EDR-001 low", "EDR-006 medium"}},
		{"written program called npm", append(append([]Event{write(10, 5, "/srv/npm")}, fork(12, 10), exec(12, 10, "/srv/npm", "npm", "i")), write(12, 9, "/usr/bin/ls")), []string{"EDR-006 high", "EDR-004 high"}},
		{"the same script name in two folders", []Event{write(10, 5, "/srv/a/run"), write(10, 6, "/srv/b/run"), fork(12, 10), at(exec(12, 10, "/bin/sh", "sh", "run"), "/srv/a"),
			fork(13, 10), at(exec(13, 10, "/bin/sh", "sh", "run"), "/srv/b")}, []string{"EDR-001 low", "EDR-006 medium", "EDR-006 medium"}},
		{"script in an open file", []Event{fork(12, 10), {Type: evExec, PID: 12, File: "/proc/self/fd/4", Interp: "/bin/sh", Args: []string{"/bin/sh", "/proc/self/fd/4"}}}, []string{"EDR-001 low", "EDR-015 medium"}},
		{"script in an open file, for a shell", append(tool("bash", "/proc/self/fd/4"), tool("python3", "/dev/fd/4")...), []string{"EDR-001 low", "EDR-015 medium", "EDR-015 medium"}},
		{"program that calls itself ps", append([]Event{fork(12, 10), exec(12, 10, "/tmp/ps", "ps", "aux")}, read(12, "/proc/1/environ")), []string{"EDR-012 medium"}},
		{"written script called npm", append(script("/srv/npm", "node", "/srv/npm", "i"), write(12, 9, "/usr/bin/ls")), []string{"EDR-006 medium", "EDR-004 high"}},
		{"written program through the loader", []Event{write(10, 5, "/srv/p"), fork(12, 10), exec(12, 10, "/lib64/ld-linux-x86-64.so.2", "ld-linux-x86-64.so.2", "--library-path", "/x", "/srv/p", "y")}, []string{"EDR-006 high"}},
		{"npm start", []Event{fork(12, 10), exec(12, 10, "/usr/bin/node", "node", "/usr/bin/npm", "start"), fork(13, 12), exec(13, 12, "/bin/sh", "sh", "-c", "node s.js"),
			fork(14, 13), exec(14, 13, "/usr/bin/node", "node", "s.js"), connect(14, "10.0.0.5:5432"), fork(15, 14), exec(15, 14, "/bin/sh", "sh", "-c", "wget h"),
			exec(15, 14, "/usr/bin/wget", "wget", "h"), connect(15, "203.0.113.5:80")}, []string{"EDR-001 low", "EDR-001 low", "EDR-008 medium"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewEngine(sigma, &Intel{})
			g.Handle(exec(10, 1, "/usr/bin/node", "node", "s.js"))
			var got []string
			for _, e := range tt.events {
				_, a := g.Handle(e)
				got = append(got, own(a)...)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// With enough rights a process can move to a cgroup with another ID. It keeps its ancestry.
func TestMovedToAnotherCgroup(t *testing.T) {
	tree := NewTree()
	tree.Apply(in(exec(10, 1, "/usr/bin/node", "node"), "a"))
	tree.Apply(fork(11, 10))
	p := tree.Apply(in(exec(11, 10, "/bin/sh", "sh", "-c", "id"), "f"))
	if p.Chain() != "node > sh" || p.Origin != "node" || !slices.Equal(ruleLevels(checkExec(p)), []string{"EDR-001 low"}) {
		t.Errorf("chain %q, origin %q", p.Chain(), p.Origin)
	}
}

func TestLongLines(t *testing.T) {
	bad := strings.Repeat("\x01", 2000)
	name := strings.Repeat("\xff", 250)
	tree := NewTree()
	for i := range uint32(8) {
		tree.Apply(exec(10+i, 9+i, "/usr/bin/"+name, "node", bad))
	}
	p := tree.procs[17]
	p.Cwd, p.File = "/"+bad, "/x"+bad
	var b strings.Builder
	o := NewOutput(&b, "h")
	e := rename(17, 5, "/"+bad, "/"+bad)
	if err := o.event(p, e, []Alert{{Rule: "EDR-004", Severity: "high", Reason: "x"}}, false); err != nil || o.w.Flush() != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil || len(line) > 16384 || r["shortened"] != true || r["path"] == "" || r["args"] == nil {
			t.Errorf("%d bytes, %v", len(line), err)
		}
	}
	for s, want := range map[string]int{"a\"\\\n": 11, "\x01é\u2028": 14, "\xff": 6} {
		if got := jsonLen(s); got < len(mustJSON(s))-2 || got > want {
			t.Errorf("%q: %d, JSON needs %d", s, got, len(mustJSON(s))-2)
		}
	}
	if got := cut("ab\x01cd", 8); got != "ab\x01" {
		t.Errorf("cut: %q", got)
	}
}

func mustJSON(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestDecodeSmallEvents(t *testing.T) {
	le := binary.LittleEndian
	value := func(a, b uint32) func([]byte) { return func(d []byte) { le.PutUint32(d, a); le.PutUint32(d[4:], b) } }
	if e, err := decode(sample(evTrace, valueSize, value(99, 0))); err != nil || e.Target != 99 || e.PID != 42 {
		t.Errorf("trace: %+v, %v", e, err)
	}
	if e, err := decode(sample(evSocket, valueSize, value(17, 3))); err != nil || e.Family != 17 || e.Proto != 3 {
		t.Errorf("socket: %+v, %v", e, err)
	}
	file := sample(evFile, fileSize, func(b []byte) { le.PutUint32(b[12:], 4|8); copy(b[16:], "/x") })
	if e, err := decode(file); err != nil || !e.Emptied || e.Created || e.Read {
		t.Errorf("emptied file: %+v, %v", e, err)
	}
	for target, want := range map[string]string{"/etc/passwd": "/etc/passwd", "../../etc": "/etc", "x": "/srv/x"} {
		b := sample(evSymlink, renameSize, func(b []byte) {
			le.PutUint32(b[12:], uint32(len(target)+1))
			le.PutUint32(b[16:], 9)
			copy(b[24:], target)
			copy(b[24+pathSize:], "link\x00srv\x00")
		})
		if e, err := decode(b); err != nil || e.Path != "/srv/link" || e.From != want {
			t.Errorf("link to %s: %+v, %v", target, e, err)
		}
	}
	long := sample(evSymlink, renameSize, func(b []byte) { le.PutUint32(b[12:], 0xffffffff); copy(b[24:], "/tmp") })
	if e, err := decode(long); err != nil || e.From != "" {
		t.Errorf("link to a long name: %+v, %v", e, err)
	}
	for kind, mode := range map[uint32]uint32{evDelete: 0, evChmod: 0o4755, evTruncate: 0} {
		b := sample(kind, renameSize, func(b []byte) {
			le.PutUint32(b[12:], 6) // the length of the names
			le.PutUint32(b[20:], mode)
			copy(b[24:], "x\x00srv\x00")
		})
		if e, err := decode(b); err != nil || e.Path != "/srv/x" || e.Mode != mode || e.Emptied != (kind == evTruncate) {
			t.Errorf("type %d: %+v, %v", kind, e, err)
		}
	}
}

func TestLists(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("# Severity: high\n#name:A: b\n::ffff:198.51.100.7\n::ffff:203.0.113.0/120\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := LoadIntel(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"198.51.100.7", "203.0.113.9"} {
		if f := in.Lookup(netip.MustParseAddr(a)); f == nil || f.Severity != "high" || f.Name != "A: b" {
			t.Errorf("%s: %+v", a, f)
		}
	}
	for _, none := range []string{"", filepath.Join(dir, "missing")} {
		if in, err := LoadIntel(none); err != nil || in.Len() != 0 {
			t.Errorf("folder %q: %v", none, err)
		}
	}
}

func TestWrongExceptions(t *testing.T) {
	for text, good := range map[string]bool{
		"- {rule: EDR-004, why: x}\n":                               true,
		"---\n- {rule: EDR-004, why: x, path: /a}\n...\n":           true,
		"# only a comment\n":                                        true,
		"- {rule: EDR-004, why: x, path: }\n":                       false,
		"- {rule: EDR-004, why: x, path: ''}\n":                     false,
		"- {rule: EDR-004, why: x, chain: [a]}\n":                   false,
		"- {rule: EDR-004, why: x}\n---\n- {rule: EDR-5, why: x}\n": false,
		"- {rule: EDR-004}\n":                                       false,
		"- {rule: EDR-004, why: x, file: /a}\n":                     false,
		"- {rule: EDR-004, why: x, path: '('}\n":                    false,
	} {
		f := filepath.Join(t.TempDir(), "x.yaml")
		os.WriteFile(f, []byte(text), 0o600)
		if _, err := LoadExceptions(f); (err == nil) != good {
			t.Errorf("%q: %v", text, err)
		}
	}
	for name, want := range map[string]bool{"EDR-001": true, "EDR-028": true, "EDR-030": false, "EDR-000": false, "EDR-4": false, "EDR-0004": false, "001": false} {
		if isOwnRule(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

// Medium Sigma alerts are low for start scripts, administrators and installations, but not for what a service or an
// unknown program does. Results are kept for equal commands, so both have to give the same in any order.
func TestSigmaLevels(t *testing.T) {
	sigma, _ := LoadSigma()
	levels := func(alerts []Alert) (out []string) {
		for _, a := range alerts {
			if a.Author != "" {
				out = append(out, a.Severity)
			}
		}
		return out
	}
	const passwd = "sh|-c|ping -c 1 h; cat /etc/passwd"
	for range 2 {
		for _, tt := range []struct {
			chain []string
			want  []string
		}{
			{[]string{"bash", "chmod|+x|/tmp/x"}, []string{"low"}},
			{[]string{"python3", "bash", "chmod|+x|/tmp/x"}, []string{"medium"}},
			{[]string{"node|/usr/bin/npm|i", "bash", "chmod|+x|/tmp/x"}, []string{"low"}},
			{[]string{"/app/gitea|web", "bash", "chmod|+x|/tmp/x"}, []string{"medium"}}, // a server that the sensor does not know
			{[]string{"tini|--|x", "bash", "chmod|+x|/tmp/x"}, []string{"low"}},
			{[]string{"php-fpm", passwd}, []string{"medium"}},
			{[]string{"php-fpm", "sh|-c|python3 --version"}, []string{"low"}},
			{[]string{"java|-jar|app.jar", "/bin/sh|-c|df -k"}, []string{"low"}},
		} {
			tree := NewTree()
			tree.Apply(in(exec(1, 0, "/sbin/tini", "tini"), "a"))
			if got := levels(sigma.CheckExec(start(tree, tt.chain...))); !slices.Equal(got, tt.want) {
				t.Errorf("%q: %q, want %q", tt.chain, got, tt.want)
			}
		}
	}
	p := start(NewTree(), "/app/gitea|web", "sh")
	if got := levels(sigma.CheckFile(p, write(0, 5, "/etc/sudoers.d/x"))); len(got) == 0 || slices.Contains(got, "low") {
		t.Errorf("sudo rule written by a server that is not known: %q", got)
	}
}

// Containers can share a volume, and then they write the same files.
func TestSharedVolume(t *testing.T) {
	sigma, _ := LoadSigma()
	service := func() *Engine {
		g := NewEngine(sigma, &Intel{})
		g.Handle(in(exec(10, 1, "/usr/bin/node", "node"), "a"))
		g.Handle(in(exec(20, 1, "/usr/bin/node", "node"), "b"))
		return g
	}
	run := func(g *Engine, path string, ino uint64) []string {
		e := in(exec(21, 20, path, path), "b")
		e.ID = FileID{1, ino}
		g.Handle(fork(21, 20))
		_, a := g.Handle(e)
		return own(a)
	}
	g := service()
	for i := range uint64(maxWritten * 3 / 5) {
		g.Handle(write(10, 100+i, fmt.Sprint("/srv/", i)))
	}
	g.Handle(write(20, 1, "/srv/evil"))
	for range maxWritten + 1 {
		g.Handle(write(20, 2, "/data/app.log"))
		g.Handle(write(10, 2, "/data/app.log"))
	}
	if got := run(g, "/srv/evil", 1); !slices.Equal(got, []string{"EDR-006 high"}) {
		t.Errorf("a common log made the sensor forget another file: %q", got)
	}

	g = service()
	g.Handle(write(10, 1, "/data/tool"))
	g.Handle(write(20, 1, "/data/tool"))
	g.Handle(Event{Type: evExit, PID: 10})
	g.Handle(in(exec(30, 1, "/usr/bin/node", "node"), "c"))
	if got := run(g, "/other/tool", 1); !slices.Equal(got, []string{"EDR-006 high"}) {
		t.Errorf("the end of another container made the sensor forget a file: %q", got)
	}
}

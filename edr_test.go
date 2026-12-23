package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func exec(pid, ppid uint32, file string, args ...string) Event {
	return Event{Type: evExec, PID: pid, PPID: ppid, File: file, Interp: file, Args: args}
}
func fork(pid, ppid uint32) Event { return Event{Type: evFork, PID: pid, PPID: ppid} }

func TestRules(t *testing.T) {
	node := []Event{exec(10, 1, "/usr/local/bin/node", "node", "server.js")}
	tests := []struct {
		name   string
		events []Event
		chain  string // of the last program
		want   []string
	}{
		{"node starts node", []Event{fork(11, 10), exec(11, 10, "/usr/local/bin/node", "node", "npm", "ls", "$(id)")}, "node > node", nil},
		{"plain shell command", []Event{fork(11, 10), exec(11, 10, "/bin/sh", "/bin/sh", "-c", "npm ls")}, "node > sh", []string{"EDR-001"}},
		{"command substitution", []Event{
			fork(11, 10), exec(11, 10, "/bin/sh", "/bin/sh", "-c", "npm ls $(id)"),
			fork(12, 11), fork(13, 12), exec(13, 12, "/usr/bin/id", "id"),
		}, "node > sh > id", []string{"EDR-001", "EDR-002", "EDR-003"}},
		{"shell replaced by the command", []Event{
			fork(11, 10), exec(11, 10, "/bin/sh", "/bin/sh", "-c", "id"), exec(11, 10, "/usr/bin/id", "id"),
		}, "node > sh > id", []string{"EDR-001", "EDR-003"}},
		{"shell exits before its child runs", []Event{
			fork(11, 10), exec(11, 10, "/bin/sh", "/bin/sh", "-c", "id &"), fork(12, 11),
			{Type: evExit, PID: 11}, exec(12, 1, "/usr/bin/id", "id"),
		}, "node > sh > id", []string{"EDR-001", "EDR-003"}},
		{"operator shell, not the service", []Event{
			exec(20, 1, "/bin/sh", "sh"), fork(21, 20), exec(21, 20, "/usr/bin/id", "id"),
		}, "sh > id", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, got, last := NewTree(), []string(nil), (*Proc)(nil)
			for _, e := range append(slices.Clone(node), tt.events...) {
				if p := tree.Apply(e); p != nil {
					last = p
					for _, a := range checkExec(p) {
						got = append(got, a.Rule)
					}
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("rules = %v, want %v", got, tt.want)
			}
			if c := last.Chain(); c != tt.chain {
				t.Errorf("chain = %q, want %q", c, tt.chain)
			}
		})
	}
}

func TestShellCommand(t *testing.T) {
	for want, args := range map[string][]string{
		"id":  {"sh", "-c", "id"},
		"ls":  {"bash", "-lc", "ls"},
		"pwd": {"bash", "--norc", "-c", "pwd"},
		"":    {"sh", "script.sh", "x"},
	} {
		if got := shellCommand(args); got != want {
			t.Errorf("%q: got %q, want %q", args, got, want)
		}
	}
}

func TestContainer(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for cg, want := range map[string]string{id: id, "docker-" + id + ".scope": id, "cri-containerd-" + id + ".scope": id, "libpod-" + id + ".scope": id,
		"libpod-conmon-" + id + ".scope": "", "crio-conmon-" + id + ".scope": "", "crio-" + id + ".scope": id, "init.scope": "", "container": "",
		"kubepods-burstable-pod01234567_89ab_cdef_0123_456789abcdef.slice": ""} {
		if got := containerID(cg); got != want {
			t.Errorf("%s: got %q", cg, got)
		}
	}
	tree := NewTree()
	inside := exec(10, 1, "/bin/sh", "sh")
	inside.Cgroup = id
	tree.Apply(inside)
	tree.Apply(fork(11, 10))
	if p := tree.Apply(exec(11, 10, "/bin/id", "id")); p.ContainerID != id || p.Container != id[:12] {
		t.Errorf("a process that left the cgroup of its container: %q", p.Container)
	}
}

// A process can be in a cgroup so far below its container that the kernel side does not find the ID.
func TestSeedContainerOfParent(t *testing.T) {
	id := strings.Repeat("ab", 32)
	tree := NewTree()
	tree.Seed([]Event{
		{Type: evRunning, PID: 12, PPID: 11, File: "python3"},
		{Type: evRunning, PID: 11, PPID: 10, File: "sh"},
		{Type: evRunning, PID: 10, PPID: 1, File: "node", Cgroup: "docker-" + id + ".scope"},
		{Type: evRunning, PID: 1, File: "systemd"},
	})
	for pid, want := range map[uint32]string{1: "", 10: id, 11: id, 12: id} {
		if got := tree.procs[pid].ContainerID; got != want {
			t.Errorf("PID %d: container %q, want %q", pid, got, want)
		}
	}
}

func TestSeed(t *testing.T) {
	tree := NewTree()
	tree.Seed([]Event{
		{Type: evRunning, PID: 11, PPID: 10, File: "node", Args: []string{"node", "server.js"}},
		{Type: evRunning, PID: 10, PPID: 0, File: "busybox", Args: []string{"/bin/sh", "start.sh"}},
	})
	tree.Apply(fork(12, 11))
	p := tree.Apply(exec(12, 11, "/bin/sh", "sh", "-c", "id"))
	if got := p.Chain(); got != "sh > node > sh" {
		t.Errorf("chain = %q", got)
	}
	if a := checkExec(p); len(a) != 1 || a[0].Rule != "EDR-001" {
		t.Errorf("alerts = %v", a)
	}
	for args, want := range map[string]string{"/usr/bin/python3 a.py": "python3", "python": "python", "python3.13": "python3.13", "pyth": "python3.13", "x": "python3.13"} {
		tree.Seed([]Event{{Type: evRunning, PID: 20, File: "python3.13", Args: strings.Fields(args)}})
		if got := tree.procs[20].Image; got != want {
			t.Errorf("%s is named %s, want %s", args, got, want)
		}
	}
}

func TestSigma(t *testing.T) {
	s, err := LoadSigma()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d rules, skipped %q", s.Len(), s.skipped)
	if s.Len() != 131 {
		t.Errorf("%d rules loaded", s.Len())
	}
	for _, r := range slices.Concat(s.rules["process_creation"], s.rules["file_event"], s.rules["network_connection"]) {
		if r.Author == "" || r.ID == "" || r.Level == "" {
			t.Errorf("%s: author, id or level is missing", r.Title)
		}
	}
	const tmpShell = "Shell Execution Of Process Located In Tmp Directory"
	check := func(name string, want bool, events ...Event) {
		tree, last := NewTree(), (*Proc)(nil)
		for _, e := range events {
			if p := tree.Apply(e); p != nil {
				last = p
			}
		}
		got := slices.ContainsFunc(s.CheckExec(last), func(a Alert) bool { return a.Reason == tmpShell && a.Author != "" })
		if got != want {
			t.Errorf("%s: match = %v, want %v", name, got, want)
		}
	}
	check("parent in /tmp", true, exec(5, 1, "/tmp/x"), fork(6, 5), exec(6, 5, "/bin/sh", "sh"))
	check("parent elsewhere", false, exec(5, 1, "/usr/bin/x"), fork(6, 5), exec(6, 5, "/bin/sh", "sh"))
	check("same process was in /tmp before", false, exec(5, 1, "/usr/bin/x"), fork(6, 5), exec(6, 5, "/tmp/x"), exec(6, 5, "/bin/sh", "sh"))
}

func write(pid uint32, ino uint64, path string) Event {
	return Event{Type: evFile, PID: pid, ID: FileID{1, ino}, Path: path, Created: true}
}
func connect(pid uint32, dest string) Event {
	return Event{Type: evConnect, PID: pid, Dest: netip.MustParseAddrPort(dest)}
}

func rename(pid uint32, ino uint64, from, to string) Event {
	return Event{Type: evRename, PID: pid, ID: FileID{1, ino}, From: from, Path: to}
}
func read(pid uint32, path string) Event { return Event{Type: evRead, PID: pid, Path: path} }
func crash(pid, signal uint32) Event     { return Event{Type: evExit, PID: pid, Signal: signal} }

func at(e Event, cwd string) Event { e.Cwd = cwd; return e }

func TestEngine(t *testing.T) {
	sigma, err := LoadSigma()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("# severity: high\n198.51.100.0/24\n2001:db8::7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	intel, err := LoadIntel(dir)
	if err != nil {
		t.Fatal(err)
	}
	run := func(pid uint32, ino uint64, file string) []Event {
		e := exec(pid, 10, file, file)
		e.ID = FileID{1, ino}
		return []Event{fork(pid, 10), e}
	}
	sh := []Event{fork(11, 10), exec(11, 10, "/bin/sh", "sh", "-c", "x")}
	tests := []struct {
		name   string
		events []Event
		want   []string
	}{
		{"log file", []Event{write(10, 5, "/var/log/app.log")}, nil},
		{"temporary file, reported once", []Event{write(10, 5, "/tmp/a"), write(10, 6, "/tmp/b")}, []string{"EDR-007"}},
		{"web shell", []Event{write(10, 5, "/app/public/x.php")}, []string{"EDR-005"}},
		{"login key", []Event{write(10, 5, "/root/.ssh/authorized_keys")}, []string{"EDR-004"}},
		{"package manager", []Event{fork(11, 10), exec(11, 10, "/usr/bin/node", "node", "/usr/bin/npm", "i"), write(11, 5, "/app/node_modules/x/y.js")}, []string{"EDR-022"}},
		{"installed program is run", append([]Event{fork(11, 10), at(exec(11, 10, "/usr/bin/python3", "python3", "-m", "venv", "v"), "/"),
			fork(13, 11), exec(13, 11, "/v/bin/python3", "/v/bin/python3", "-c", "x"), write(13, 5, "/v/bin/pip")}, run(12, 5, "/v/bin/pip")...), []string{"EDR-022"}},
		{"package writes a login key", []Event{fork(11, 10), exec(11, 10, "/usr/bin/node", "node", "/usr/bin/npm", "i"),
			fork(13, 11), exec(13, 11, "/usr/bin/node", "node", "postinstall.js"), write(13, 5, "/root/.ssh/authorized_keys")}, []string{"EDR-022", "EDR-004"}},
		{"service replaces a system program", []Event{write(10, 5, "/usr/bin/ls")}, []string{"EDR-004"}},
		{"written, renamed and run", append([]Event{write(10, 5, "/srv/a")}, run(12, 5, "/srv/b")...), []string{"EDR-006"}},
		{"written script is run", append([]Event{write(10, 5, "/srv/a")}, run(12, 99, "/srv/a")...), []string{"EDR-006"}},
		{"inode used again by another program", append([]Event{write(10, 5, "/srv/a"), exec(20, 1, "/sbin/apk", "apk"), write(20, 5, "/srv/tool")}, run(12, 5, "/srv/tool")...), nil},
		{"service connects by itself", []Event{connect(10, "203.0.113.5:443")}, nil},
		{"port 0 is not a connection", []Event{connect(10, "198.51.100.7:0")}, nil},
		{"listed address", []Event{connect(10, "198.51.100.7:443"), connect(10, "198.51.100.7:443")}, []string{"EDR-009"}},
		{"listed IPv6 address", []Event{connect(10, "[2001:db8::7]:443"), connect(10, "[2001:db8::8]:443")}, []string{"EDR-009"}},
		{"shell connects", append(slices.Clone(sh), connect(11, "203.0.113.5:443")), []string{"EDR-001", "EDR-008"}},
		{"shell connects to itself", append(slices.Clone(sh), connect(11, "127.0.0.1:443")), []string{"EDR-001"}},
		{"program file under its final name", []Event{rename(10, 5, "/app/x.tmp", "/app/x.js")}, []string{"EDR-005"}},
		{"PHP upload that can be run", []Event{rename(10, 5, "/tmp/phpAb12Cd", "/srv/uploads/a.php")}, []string{"EDR-010"}},
		{"PHP upload of a web server setting", []Event{rename(10, 5, "/tmp/phpAb12Cd", "/srv/uploads/.htaccess")}, []string{"EDR-010"}},
		{"PHP upload of a picture", []Event{rename(10, 5, "/tmp/phpAb12Cd", "/srv/uploads/a.gif")}, nil},
		{"system file replaced by a rename", []Event{rename(10, 5, "/srv/x", "/etc/passwd")}, []string{"EDR-004"}},
		{"package manager renames", []Event{fork(11, 10), exec(11, 10, "/usr/bin/node", "node", "/usr/bin/npm", "i"), rename(11, 5, "/app/a", "/app/a.js")}, []string{"EDR-022"}},
		{"written script renamed by another program and run", append([]Event{write(10, 5, "/srv/a"), exec(20, 1, "/bin/mv", "mv"), rename(20, 5, "/srv/a", "/srv/b")},
			run(12, 99, "/srv/b")...), []string{"EDR-006"}},
		{"written script run by its first name after a hard link", append([]Event{write(10, 5, "/srv/a"), rename(10, 5, "/srv/a", "/srv/b")},
			run(12, 99, "/srv/a")...), []string{"EDR-006"}},
		{"written script run by a relative name", append([]Event{write(10, 5, "/srv/a.sh"), fork(12, 10)}, at(Event{Type: evExec, PID: 12, File: "./a.sh", Interp: "/bin/sh",
			Args: []string{"/bin/sh", "./a.sh"}, ID: FileID{1, 99}}, "/srv")), []string{"EDR-005", "EDR-001", "EDR-006"}},
		{"written script given to a shell", append([]Event{write(10, 5, "/srv/a"), exec(20, 1, "/bin/sh", "sh")}, at(exec(20, 1, "/bin/sh", "sh", "-e", "a"), "/srv")), []string{"EDR-006"}},
		{"unclean path", append([]Event{write(10, 5, "/srv/a")}, run(12, 99, "/tmp/../srv/a")...), []string{"EDR-006"}},
		{"path too long to be known", []Event{write(10, 5, ""), exec(20, 1, "/bin/sh", "sh")}, nil},
		{"program without a file", []Event{fork(11, 10), {Type: evExec, PID: 11, File: "/dev/fd/3", Interp: "/dev/fd/3", Args: []string{"x"}, Unlinked: true}}, []string{"EDR-015"}},
		{"password file after a harmless one", []Event{read(10, "/root/.netrc"), read(10, "/etc/shadow")}, []string{"EDR-012", "EDR-012"}},
		{"walk through all processes", []Event{read(10, "/proc/1/environ"), read(10, "/proc/2/environ"), read(10, "/proc/3/environ")}, []string{"EDR-012"}},
		{"web shell after a cache file", []Event{write(10, 5, "/srv/cache/a.php"), write(10, 6, "/srv/cache/b.php"), write(10, 7, "/srv/up/x.php")}, []string{"EDR-005", "EDR-005"}},
		{"web shell after a script", []Event{write(10, 5, "/app/a.js"), write(10, 6, "/app/x.php")}, []string{"EDR-005", "EDR-005"}},
		{"file opened for reading and writing", []Event{{Type: evFile, PID: 10, Path: "/root/.netrc", Read: true}}, []string{"EDR-012"}},
		{"another file takes the name", append([]Event{write(10, 5, "/srv/a"), exec(20, 1, "/bin/mv", "mv"), rename(20, 6, "/opt/tool", "/srv/a")},
			run(12, 6, "/srv/a")...), nil},
		{"password file", []Event{read(10, "/etc/shadow"), read(10, "/etc/shadow")}, []string{"EDR-012"}},
		{"environment of a process", []Event{read(10, "/proc/1/environ")}, []string{"EDR-012"}},
		{"file that only has the same name", []Event{read(10, "/app/token"), read(10, "/srv/shadow")}, nil},
		{"login program", []Event{fork(11, 10), exec(11, 10, "/bin/su", "su", "app"), read(11, "/etc/shadow")}, nil},
		{"not a service", []Event{exec(20, 1, "/bin/cat", "cat"), read(20, "/etc/shadow")}, nil},
		{"crash", []Event{crash(10, 11)}, []string{"EDR-011"}},
		{"stopped from outside", []Event{crash(10, 9)}, nil},
		{"crash of something else", []Event{exec(20, 1, "/bin/x", "x"), crash(20, 11)}, nil},
		{"java agent", []Event{fork(11, 10), exec(11, 10, "/usr/bin/java", "java", "-javaagent:/srv/a.jar", "-cp", "x")}, []string{"EDR-013"}},
		{"java", []Event{fork(11, 10), exec(11, 10, "/usr/bin/java", "java", "-Xmx1g", "-cp", "x")}, nil},
		{"git option that runs a command", []Event{fork(11, 10), exec(11, 10, "/usr/bin/git", "git", "fetch-pack", "--exec=touch /x;:", "r")}, []string{"EDR-013"}},
		{"git", []Event{fork(11, 10), exec(11, 10, "/usr/bin/git", "git", "-c", "core.hooksPath=/dev/null", "fetch", "--upload-pack=git-upload-pack", "r")}, nil},
		{"metadata service", []Event{connect(10, "169.254.169.254:80")}, []string{"EDR-014"}},
		{"metadata service written as IPv6", []Event{connect(10, "[64:ff9b::a9fe:a9fe]:80")}, []string{"EDR-014"}},
		{"private address written as IPv6", []Event{connect(10, "[2002:a00:1::]:80")}, []string{"EDR-014"}},
		{"NAT64 to a public address", []Event{connect(10, "[64:ff9b::808:808]:443")}, nil},
		{"private address", []Event{connect(10, "10.0.0.1:5432"), connect(10, "[::1]:80"), connect(10, "[::]:80")}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, got := NewEngine(sigma, intel), []string(nil)
			for _, e := range append([]Event{exec(10, 1, "/usr/local/bin/node", "node", "server.js")}, tt.events...) {
				_, alerts := g.Handle(e)
				for _, a := range alerts {
					if a.Author == "" { // Sigma has its own test
						got = append(got, a.Rule)
					}
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("rules = %v, want %v", got, tt.want)
			}
		})
	}

	g := NewEngine(sigma, intel)
	now := time.Now()
	g.now = func() time.Time { return now }
	g.Handle(exec(10, 1, "/usr/local/bin/node", "node", "server.js"))
	count := func() int { _, a := g.Handle(write(10, 5, "/tmp/a")); return len(a) }
	if a, b := count(), count(); a != 1 || b != 0 {
		t.Errorf("repeated alert: %d then %d", a, b)
	}
	if now = now.Add(2 * time.Minute); count() != 1 {
		t.Error("alert did not come back after a minute")
	}

	raised := 0
	for pid := uint32(200); pid < 250; pid++ { // a loop that runs the same command
		g.Handle(fork(pid, 10))
		_, a := g.Handle(exec(pid, 10, "/bin/sh", "sh", "-c", "id"))
		for _, a := range a {
			if a.Rule == "EDR-001" {
				raised++
			}
		}
	}
	if raised != 1 || g.repeated < 49 {
		t.Errorf("the same command 50 times: %d alerts, %d repeated", raised, g.repeated)
	}

	var levels []string
	for pid := uint32(30); pid < 34; pid++ {
		g.Handle(fork(pid, 10))
		_, a := g.Handle(crash(pid, 11))
		levels = append(levels, a[0].Severity)
	}
	if !slices.Equal(levels, []string{"medium", "medium", "high", "medium"}) {
		t.Errorf("repeated crashes: %q", levels)
	}

	titles := func(e Event) (out []string) {
		_, alerts := g.Handle(e)
		for _, a := range alerts {
			if a.Author != "" {
				out = append(out, a.Reason)
			}
		}
		return out
	}
	if got := titles(write(10, 9, "/etc/cron.d/x")); len(got) != 1 {
		t.Errorf("Sigma cron rule: %q", got)
	}
	if got := titles(connect(10, "203.0.113.5:4444")); len(got) != 1 {
		t.Errorf("Sigma port rule: %q", got)
	}
	if got := titles(connect(10, "10.1.2.3:4444")); len(got) != 0 {
		t.Errorf("Sigma port rule on a private address: %q", got)
	}
}

func TestIntelRefusesBadEntries(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "10.0.0.0/8", "127.0.0.1", "192.168.1.1", "nonsense", "::/0"} {
		if _, err := parsePrefix(s); err == nil {
			t.Errorf("%s was accepted", s)
		}
	}
}

// TestWrittenFilesPerContainer checks that one container cannot make the sensor forget the files of another.
func TestWrittenFilesPerContainer(t *testing.T) {
	sigma, err := LoadSigma()
	if err != nil {
		t.Fatal(err)
	}
	g := NewEngine(sigma, &Intel{})
	service := func(pid uint32, id string) {
		e := exec(pid, 1, "/usr/bin/node", "node", "s.js")
		e.Cgroup = strings.Repeat(id, 64)
		g.Handle(e)
	}
	service(10, "a")
	service(20, "b")
	g.Handle(write(10, 1, "/srv/a"))
	for i := range uint64(maxWritten + 10) {
		g.Handle(write(20, 100+i, fmt.Sprint("/srv/", i)))
	}
	if n := len(g.byID); n != maxWritten+1 {
		t.Errorf("%d files remembered", n)
	}
	g.Handle(fork(11, 10))
	if _, a := g.Handle(exec(11, 10, "/srv/a", "a")); !slices.ContainsFunc(a, func(a Alert) bool { return a.Rule == "EDR-006" }) {
		t.Errorf("the file of the first container was forgotten: %v", a)
	}
}

// sample builds a record as the kernel side sends it.
func sample(kind uint32, size int, fill func(b []byte)) []byte {
	b := make([]byte, size)
	le := binary.LittleEndian
	le.PutUint32(b, kind)
	le.PutUint32(b[4:], 42)
	le.PutUint32(b[8:], 7)
	le.PutUint32(b[12:], 1000)
	le.PutUint64(b[16:], 123)
	le.PutUint64(b[24:], 99)
	if fill != nil {
		fill(b[hdrSize:])
	}
	return b
}

func TestDecode(t *testing.T) {
	le := binary.LittleEndian
	names := func(b []byte, length *[]byte, text string) {
		copy(b, text)
		le.PutUint32(*length, uint32(len(text)))
	}
	head := Event{PID: 42, PPID: 7, UID: 1000, Time: 123, Start: 99}
	with := func(change func(e *Event)) Event { e := head; change(&e); return e }
	for _, tt := range []struct {
		name string
		b    []byte
		want Event
	}{
		{"fork", sample(evFork, hdrSize, nil), with(func(e *Event) { e.Type = evFork })},
		{"exec", sample(evExec, execSize, func(b []byte) {
			le.PutUint32(b, 5000) // the real length
			le.PutUint32(b[4:], 8)
			le.PutUint64(b[8:], 77)
			le.PutUint32(b[16:], 3)
			le.PutUint32(b[20:], 1)
			length := b[24:]
			names(b[32+608:], &length, "up\x00srv\x00")
			copy(b[32:], "docker-x")
			copy(b[32+96:], "./a.sh")
			copy(b[32+352:], "/bin/sh")
			copy(b[32+608+pathSize:], "sh\x00./a.sh\x00")
		}), with(func(e *Event) {
			*e = Event{Type: evExec, PID: 42, PPID: 7, UID: 1000, Time: 123, Start: 99, Cgroup: "docker-x", File: "./a.sh", Interp: "/bin/sh", Cwd: "/srv/up",
				Args: []string{"sh", "./a.s"}, Truncated: true, Unlinked: true, ID: FileID{3, 77}}
		})},
		{"program without a useful name", sample(evExec, execSize, func(b []byte) {
			cwd, exe := b[24:], b[28:]
			names(b[32+608:], &cwd, "srv\x00")
			copy(b[32+96:], "./a")
			copy(b[32+352:], "/proc/self/root/bin/sh")
			names(b[32+608+pathSize+2048:], &exe, "dash\x00bin\x00usr\x00")
		}), with(func(e *Event) {
			e.Type, e.File, e.Interp, e.Exe, e.Cwd = evExec, "./a", "/usr/bin/dash", "/usr/bin/dash", "/srv"
		})},
		{"file opened after chroot", sample(evOpen, renameSize, func(b []byte) {
			le.PutUint32(b[20:], 4|8)
			path := b[12:]
			names(b[24:], &path, "passwd\x00etc\x00")
		}), with(func(e *Event) { e.Type, e.Path, e.Emptied = evFile, "/etc/passwd", true })},
		{"file", sample(evFile, fileSize, func(b []byte) {
			le.PutUint64(b, 77)
			le.PutUint32(b[8:], 3)
			le.PutUint32(b[12:], 1|2|4|8)
			copy(b[16:], "/srv/x")
		}), with(func(e *Event) {
			e.Type, e.ID, e.Path, e.Created, e.Read = evFile, FileID{3, 77}, "/srv/x", true, true
		})},
		{"rename", sample(evRename, renameSize, func(b []byte) {
			le.PutUint64(b, 77)
			le.PutUint32(b[8:], 3)
			from, to := b[12:], b[16:]
			names(b[24:], &from, "a\x00tmp\x00")
			names(b[24+pathSize:], &to, "x.php\x00uploads\x00srv\x00")
		}), with(func(e *Event) {
			e.Type, e.ID, e.From, e.Path = evRename, FileID{3, 77}, "/tmp/a", "/srv/uploads/x.php"
		})},
		{"exit with a core dump", sample(evExit, hdrSize, func([]byte) {}), with(func(e *Event) { e.Type, e.PPID, e.Signal = evExit, 0, 7 })},
	} {
		if tt.name == "exit with a core dump" {
			tt.b[8] |= 0x80
		}
		got, err := decode(tt.b)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %+v, %v\nwant %+v", tt.name, got, err, tt.want)
		}
		for _, b := range [][]byte{tt.b[:len(tt.b)-1], append(slices.Clone(tt.b), 0), tt.b[:3], nil} {
			if _, err := decode(b); err == nil {
				t.Errorf("%s with %d bytes was accepted", tt.name, len(b))
			}
		}
	}
	if got := joinNames(make([]byte, 10), 0xffffffff); got != "" {
		t.Errorf("a path that was too long: %q", got)
	}
	if got := joinNames(make([]byte, 10), 0); got != "/" {
		t.Errorf("the root folder: %q", got)
	}
}

func TestDecodeMappedAddress(t *testing.T) {
	b := make([]byte, connectSize)
	b[0], b[hdrSize] = evConnect, 1
	a := b[hdrSize+4:]
	a[0], a[2], a[3] = 10, 0x01, 0xbb
	copy(a[8:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7})
	e, err := decode(b)
	if err != nil || e.Dest.String() != "198.51.100.7:443" {
		t.Errorf("got %v, %v", e.Dest, err)
	}
}

type failingWriter struct{ failed bool }

func (w *failingWriter) Write(b []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return 0, errors.New("disk full")
	}
	return len(b), nil
}

func TestOutput(t *testing.T) {
	o := NewOutput(&failingWriter{}, "host")
	if err := o.write(record{Type: "x"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if o.w.Flush() == nil || o.w.Flush() == nil {
		t.Error("a failed write went unnoticed")
	}

	var b strings.Builder
	o = NewOutput(&b, "web1")
	o.boot = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tree := NewTree()
	first := exec(10, 1, "/usr/bin/node", "node", "s.js")
	first.Start, first.Cgroup = 100, strings.Repeat("a", 64)
	tree.Apply(first)
	tree.Apply(Event{Type: evFork, PID: 11, PPID: 10, Start: 200})
	e := Event{Type: evExec, PID: 11, PPID: 10, UID: 0, Start: 200, Time: 1_500_000_000, File: "x.sh", Interp: "/bin/sh", Args: []string{"/bin/sh", "x.sh", "\x1b[2J<"}, Cwd: "/srv",
		Cgroup: first.Cgroup}
	p := tree.Apply(e)
	if err := o.event(p, e, []Alert{{Rule: "EDR-001", Severity: "low", Reason: "node started a shell", Attack: []string{"T1059.004"}}}, []uint64{7}, true); err != nil {
		t.Fatal(err)
	}
	o.w.Flush()
	want := `{"type":"alert","time":"2026-01-02T03:04:06.500000Z","host":"web1","rule":"EDR-001","severity":"low","reason":"node started a shell","attack":["T1059.004"],"alert_id":7,` +
		`"container":"aaaaaaaaaaaa","container_id":"` + first.Cgroup + `","pid":11,"process_id":"11-200","ppid":10,"parent_process_id":"10-100","uid":0,"chain":"node > sh",` +
		`"exe":"/bin/sh","script":"/srv/x.sh","args":["/bin/sh","x.sh","\u001b[2J<"],"cwd":"/srv","parent_args":["node","s.js"]}` + "\n"
	if b.String() != want {
		t.Errorf("got  %s\nwant %s", b.String(), want)
	}
}

// Two embedded types with the same field name would make both disappear without an error.
func TestReadyAndStats(t *testing.T) {
	var b strings.Builder
	o := NewOutput(&b, "h")
	for _, r := range []record{{Type: "ready", Ready: &Ready{}, Intel: new(0)}, {Type: "stats", Stats: &Stats{}, Intel: new(7)}} {
		if err := o.write(r, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	o.w.Flush()
	lines := strings.Split(b.String(), "\n")
	for i, fields := range [][]string{{"schema", "version", "kernel", "sigma_rules", "sigma_commit", "intel_entries", "exceptions"},
		{"events", "lost", "alerts", "suppressed", "repeated", "rate_limited", "processes", "uptime_s", "intel_entries"}} {
		var got map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &got); err != nil {
			t.Fatal(err)
		}
		for _, f := range fields {
			if _, ok := got[f]; !ok {
				t.Errorf("%s is missing in %s", f, lines[i])
			}
		}
	}
}

func BenchmarkExec(b *testing.B) {
	g := benchmarkEngine(b)
	for i := range b.N {
		pid := uint32(1000 + i%30000)
		g.Handle(fork(pid, 10))
		g.Handle(exec(pid, 10, "/usr/bin/grep", "grep", "-r", "text", "/srv"))
		g.Handle(Event{Type: evExit, PID: pid})
	}
}

func BenchmarkFile(b *testing.B) {
	g := benchmarkEngine(b)
	for i := range b.N {
		g.Handle(write(10, uint64(i%5000), "/var/log/app.log"))
	}
}

func benchmarkEngine(b *testing.B) *Engine {
	sigma, err := LoadSigma()
	if err != nil {
		b.Fatal(err)
	}
	g := NewEngine(sigma, &Intel{})
	g.Handle(exec(10, 1, "/usr/local/bin/node", "node", "server.js"))
	b.ReportAllocs()
	b.ResetTimer()
	return g
}

// Before Linux 5.18, the arguments of running programs come from /proc.
func TestProcArgs(t *testing.T) {
	write := func(pid, cmdline, name string, ticks int) string {
		dir := t.TempDir()
		if err := os.MkdirAll(dir+"/"+pid, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := fmt.Sprintf("%s (%s) S 1 7 7 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 %d 100 200\n", pid, name, ticks)
		for file, text := range map[string]string{"cmdline": cmdline, "stat": stat} {
			if err := os.WriteFile(dir+"/"+pid+"/"+file, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	args, truncated := procArgs(write("7", "npm\x00start\x00", "a) S 1 (b", 123), 7, 1239999999)
	if !slices.Equal(args, []string{"npm", "start"}) || truncated {
		t.Errorf("got %q, %v", args, truncated)
	}
	if args, _ := procArgs(write("7", "npm\x00", "npm", 124), 7, 1239999999); args != nil {
		t.Errorf("another process with the same PID: got %q", args)
	}
	if args, truncated := procArgs(write("7", strings.Repeat("x", 3000), "x", 1), 7, 1e7); len(args) != 1 || len(args[0]) != 2048 || !truncated {
		t.Errorf("long command line: %d arguments, truncated %v", len(args), truncated)
	}
	if args, _ := procArgs(t.TempDir(), 7, 1e7); args != nil {
		t.Errorf("a process that is gone: got %q", args)
	}
}

// The programs that main.go asks for must be in the object file, each as fentry and as kprobe.
func TestHookPrograms(t *testing.T) {
	if len(bpfObject) == 0 {
		t.Skip("bpf/edr.bpf.o is not built")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"list_tasks": true, "list_tasks_old": true, "list_pids": true}
	for _, h := range slices.Concat(needed, optional) {
		want[h.program()] = true
		if h.function == "" {
			continue
		}
		h.kprobe = true
		want[h.program()] = true
		for name, section := range map[string]string{"on_" + h.name: "fentry/" + h.function, "kp_" + h.name: "kprobe/" + h.function} {
			if p := spec.Programs[name]; p == nil || p.SectionName != section {
				t.Errorf("%s is not in section %s", name, section)
			}
		}
	}
	for name := range spec.Programs {
		if !want[name] {
			t.Errorf("main.go never uses %s", name)
		}
	}
}

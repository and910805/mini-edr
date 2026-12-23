package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fake notes the signals instead of sending them.
type fake struct {
	sent  []string
	state map[uint32]byte
	err   error
}

func (f *fake) send(pid uint32, _ uint64, s unix.Signal) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, fmt.Sprint(unix.SignalName(s), " ", pid))
	f.state[pid] = map[unix.Signal]byte{unix.SIGSTOP: 'T', unix.SIGCONT: 'S', unix.SIGKILL: 0}[s]
	return nil
}

type fakeSystem struct{ *fake }

func (f fakeSystem) find(pid uint32, _ uint64) (uint32, error) { return pid, nil }

func (f fakeSystem) state(pid uint32, _ uint64) (byte, error) {
	if s, ok := f.fake.state[pid]; ok && s == 0 {
		return 0, errGone
	} else if ok {
		return s, nil
	}
	return 'S', nil
}

type bench struct {
	*desk
	g    *Engine
	f    *fake
	said []string
	now  time.Time
}

func newBench(t *testing.T, mode string) *bench {
	sigma, err := LoadSigma()
	if err != nil {
		t.Fatal(err)
	}
	g := NewEngine(sigma, &Intel{})
	b := &bench{g: g, f: &fake{state: map[uint32]byte{}}, now: time.Unix(1e9, 0)}
	folder := t.TempDir()
	b.desk = &desk{Responder: NewResponder(g.tree, mode, "high", folder), Memory: &Memory{folder: folder, engine: g}, status: func() Status { return Status{Holds: []*Hold{}} }}
	b.system, b.Responder.now, g.now = fakeSystem{b.f}, func() time.Time { return b.now }, func() time.Time { return b.now }
	b.report = func(r Response) { b.said = append(b.said, fmt.Sprintf("%s %d", r.Action, r.Hold)) }
	return b
}

// handle does what the main loop does, and returns the alerts.
func (b *bench) handle(events ...Event) (out []string) {
	for _, e := range events {
		p, alerts := b.g.Handle(e)
		for _, a := range alerts {
			b.consider(b.add(p, e, a))
		}
		b.follow(e)
		out = append(out, own(alerts)...)
	}
	return out
}

func (b *bench) take() string {
	slices.Sort(b.f.sent)
	s := strings.Join(b.f.sent, ", ")
	b.f.sent = nil
	return s
}

func inA(e Event) Event { return in(e, "a") }

func TestPause(t *testing.T) {
	node := inA(exec(10, 1, "/usr/bin/node", "node", "s.js"))
	shell := []Event{fork(12, 10), inA(exec(12, 10, "/bin/sh", "sh", "-c", "id; sleep 9")), fork(13, 12), inA(exec(13, 12, "/usr/bin/id", "id"))}
	for _, tt := range []struct {
		name, mode string
		events     []Event
		want, said string
	}{
		{"off", "", shell, "", ""},
		{"command", "program", shell, "SIGSTOP 12, SIGSTOP 13", "paused 1"},
		{"and what it still starts", "program", append(slices.Clone(shell), fork(14, 12), fork(15, 14)), "SIGSTOP 12, SIGSTOP 13, SIGSTOP 14, SIGSTOP 15", "paused 1"},
		{"others go on", "program", append([]Event{fork(20, 10), inA(exec(20, 10, "/usr/bin/convert", "convert", "a", "b"))}, shell...), "SIGSTOP 12, SIGSTOP 13", "paused 1"},
		{"container", "container", append(slices.Clone(shell), fork(14, 10)), "SIGSTOP 10, SIGSTOP 12, SIGSTOP 13, SIGSTOP 14", "paused 1"},
		{"one that ended before", "program", append(slices.Clone(shell), fork(14, 12), Event{Type: evExit, PID: 14}, fork(15, 12), inA(exec(15, 12, "/usr/bin/whoami", "whoami"))), "SIGSTOP 12, SIGSTOP 13, SIGSTOP 14, SIGSTOP 15", "paused 1"},
		{"another container goes on", "container", append([]Event{in(exec(50, 1, "/usr/bin/node", "node"), "b")}, shell...), "SIGSTOP 10, SIGSTOP 12, SIGSTOP 13", "paused 1"},
		{"the service itself", "program", []Event{write(10, 5, "/etc/cron.d/x")}, "", "skipped 0"},
		{"the container of the service", "container", []Event{write(10, 5, "/etc/cron.d/x")}, "SIGSTOP 10", "paused 1"},
		{"a process of the service", "program", []Event{fork(11, 10), write(11, 5, "/etc/cron.d/x")}, "", "skipped 0"},
		{"a worker of the application", "program", []Event{fork(11, 10), inA(exec(11, 10, "/usr/bin/node", "node", "/app/worker.js")), write(11, 5, "/etc/cron.d/x")}, "", "skipped 0"},
		{"code in the arguments", "program", []Event{fork(11, 10), inA(exec(11, 10, "/usr/bin/python3", "python3", "-c", "x")), write(11, 5, "/etc/cron.d/x")}, "SIGSTOP 11", "paused 1"},
		{"a written script", "program", []Event{write(10, 6, "/srv/x.py"), fork(11, 10), inA(exec(11, 10, "/usr/bin/python3", "python3", "/srv/x.py")), write(11, 5, "/etc/cron.d/x")}, "SIGSTOP 11", "paused 1"},
		{"only medium", "program", []Event{fork(12, 10), inA(exec(12, 10, "/usr/bin/id", "id"))}, "", ""},
		{"it has ended", "program", append(slices.Clone(shell), Event{Type: evExit, PID: 13}, Event{Type: evExit, PID: 12}), "SIGSTOP 12, SIGSTOP 13", "paused 1, ended 1"},
		{"outside containers", "program", []Event{exec(30, 1, "/usr/bin/node", "node"), fork(31, 30), exec(31, 30, "/bin/sh", "sh"), fork(32, 31), exec(32, 31, "/usr/bin/id", "id")}, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBench(t, tt.mode)
			b.handle(node)
			b.handle(tt.events...)
			if got, said := b.take(), strings.Join(b.said, ", "); got != tt.want || said != tt.said {
				t.Errorf("sent %q, said %q", got, said)
			}
		})
	}
}

func TestDecide(t *testing.T) {
	events := []Event{fork(12, 10), inA(exec(12, 10, "/bin/sh", "sh", "-c", "id; sleep 9")), fork(13, 12), inA(exec(13, 12, "/usr/bin/id", "id"))}
	attack := func(b *bench) {
		b.handle(inA(exec(10, 1, "/usr/bin/node", "node", "s.js")))
		b.handle(events...)
		b.take()
	}
	do := func(b *bench, r request) string {
		if got := b.desk.handle(r); !got.OK {
			return got.Error
		}
		return "ok"
	}

	b := newBench(t, "program")
	attack(b)
	if got := do(b, request{Do: "release", Hold: 1}); got != "ok" || b.take() != "SIGCONT 12, SIGCONT 13" || len(b.holds) != 0 {
		t.Error("release:", got, b.holds)
	}
	if got := do(b, request{Do: "release", Hold: 1}); !strings.Contains(got, "nothing") {
		t.Error("released twice:", got)
	}

	b = newBench(t, "program")
	attack(b)
	if got := do(b, request{Do: "kill", Hold: 1}); got != "ok" || b.take() != "SIGKILL 12, SIGKILL 13" || strings.Join(b.said, ",") != "paused 1,killed 1" {
		t.Error("kill:", got, b.said)
	}

	b = newBench(t, "program")
	attack(b)
	if got := do(b, request{Do: "pause", Container: "aaaa"}); got != "ok" {
		t.Error(got)
	}
	b.take()
	if r := b.desk.handle(request{Do: "release", All: true}); !r.OK || r.Message != "2 released" || len(b.holds) != 0 || b.take() != "SIGCONT 10, SIGCONT 12, SIGCONT 13" {
		t.Error("release all:", r, b.holds)
	}
	if r := b.desk.handle(request{Do: "kill", All: true}); r.OK {
		t.Error("there is no \"kill all\"")
	}

	// A program that others resume is paused again, and that is reported once.
	b = newBench(t, "program")
	attack(b)
	for range 3 {
		b.now = b.now.Add(time.Second)
		b.tick()
		b.f.state[12] = 'S'
	}
	b.now = b.now.Add(time.Second)
	if b.tick(); b.take() != "SIGSTOP 12, SIGSTOP 12, SIGSTOP 12" || strings.Join(b.said, ",") != "paused 1,resumed 1" {
		t.Error("resumed by others:", b.said)
	}

	// Also when the first look came before the signal, and the program was resumed soon after.
	b = newBench(t, "program")
	attack(b)
	b.f.state[12] = 'R'
	b.tick()
	b.now = b.now.Add(lookSoon)
	b.tick()
	b.f.state[12] = 'S'
	b.now = b.now.Add(500 * time.Millisecond)
	if b.tick(); b.take() != "SIGSTOP 12, SIGSTOP 12" || strings.Join(b.said, ",") != "paused 1,resumed 1" {
		t.Error("resumed soon:", b.said)
	}
	// And when it is never seen stopped, unless it waits for a disk and has not got the signal.
	for state, want := range map[byte]string{'S': "paused 1,resumed 1", 'D': "paused 1"} {
		b = newBench(t, "program")
		attack(b)
		for i := range 10 {
			b.f.state[12] = state
			b.tick()
			if b.soon != (i < 4) {
				t.Errorf("%c: look %d: soon is %v", state, i+1, b.soon)
			}
			b.now = b.now.Add(500 * time.Millisecond)
		}
		if strings.Join(b.said, ",") != want {
			t.Errorf("%c: %v", state, b.said)
		}
	}

	// A decision about a program does not let go what is part of a paused container.
	b = newBench(t, "program")
	attack(b)
	if got := do(b, request{Do: "pause", Container: "aaaa"}); got != "ok" || b.take() != "SIGSTOP 10, SIGSTOP 12, SIGSTOP 13" {
		t.Error("pause a container:", got)
	}
	if got := do(b, request{Do: "release", Hold: 1}); got != "ok" || b.take() != "" {
		t.Error("released from a paused container:", got)
	}
	if got := do(b, request{Do: "release", Hold: 2}); got != "ok" || b.take() != "SIGCONT 10, SIGCONT 12, SIGCONT 13" {
		t.Error("release the container:", got)
	}

	// Nothing is forgotten when the sensor is restarted.
	b = newBench(t, "program")
	attack(b)
	again := NewResponder(b.g.tree, "program", "high", b.Responder.folder)
	again.system = b.system
	if err := again.load(); err != nil || len(again.holds) != 1 || len(again.holds[1].Processes) != 2 || again.last != 1 {
		t.Errorf("after a restart: %v %v", err, again.holds)
	}
	if h := again.holds[1]; len(h.Kinds) != 1 || h.Kinds[0].Rule != "EDR-003" || h.Severity != "high" {
		t.Errorf("the alert after a restart: %+v", h)
	}
	m := &Memory{folder: b.Memory.folder, engine: b.g}
	if err := m.load(); err != nil || m.number < b.number {
		t.Error("numbers after a restart:", err, m.number, b.number)
	}
	number := b.number
	d := &desk{Responder: again, Memory: m}
	if r := d.handle(request{Do: "release", Hold: 1, Allow: true}); !r.OK || len(m.Allowed) != 1 || m.Allowed[0].Command != "id" || b.take() != "SIGCONT 12, SIGCONT 13" {
		t.Error("a false alarm after a restart:", r, m.Allowed)
	}
	if s := m.add(b.g.tree.procs[10], Event{}, Alert{}); s.id <= number {
		t.Error("a number is used twice:", s.id)
	}
	if again.load(); len(again.holds) != 0 {
		t.Error("released, but still there after a restart")
	}

	// Two alerts about one program are one decision, also if the second one ended before it could be paused.
	b = newBench(t, "program")
	attack(b)
	h := b.holds[1]
	b.f.state[14] = 0
	b.g.Handle(fork(14, 12))
	b.handle(inA(exec(14, 12, "/usr/bin/whoami", "whoami")))
	if len(b.holds) != 1 || len(h.Alerts) != 2 {
		t.Error("two alerts:", b.holds, h.Alerts)
	}

	// Without the permission nothing is held, and that is said.
	b = newBench(t, "program")
	b.f.err = unix.EPERM
	if attack(b); len(b.holds) != 0 || strings.Join(b.said, ",") != "failed 0" {
		t.Error("without permission:", b.said)
	}
	b = newBench(t, "program")
	b.f.err = unix.EACCES
	if attack(b); len(b.holds) != 0 || strings.Join(b.said, ",") != "failed 0" {
		t.Error("forbidden by AppArmor:", b.said)
	}
	for r, want := range map[*request]string{
		{Do: "pause", Alert: 99}: "not known", {Do: "pause", Container: "a"}: "at least 4", {Do: "pause", Container: "ffff"}: "no running", {Do: "x"}: "unknown", {Do: "forget", Exception: 4}: "no exception", {Do: "allow", Alert: 0}: "not known",
	} {
		if got := do(b, *r); !strings.Contains(got, want) {
			t.Errorf("%+v: %q", r, got)
		}
	}
}

func TestAllow(t *testing.T) {
	id := func(args ...string) []Event {
		return []Event{fork(12, 10), inA(exec(12, 10, "/bin/sh", "sh", "-c", "id")), fork(13, 12), inA(exec(13, 12, "/usr/bin/id", args...))}
	}
	b := newBench(t, "program")
	b.handle(inA(exec(10, 1, "/usr/bin/node", "node", "s.js")))
	count := func(events ...Event) int {
		b.now = b.now.Add(2 * time.Minute) // not only a repetition
		return strings.Count(strings.Join(b.handle(events...), ","), "EDR-003")
	}
	if n := count(id("id")...); n != 1 {
		t.Fatal(n)
	}
	if r := b.desk.handle(request{Do: "release", Hold: 1, Allow: true, Why: "health check"}); !r.OK || len(b.Allowed) != 1 || b.Allowed[0].Command != "id" || b.Allowed[0].Why != "health check" {
		t.Fatal(r.Error, b.Allowed)
	}
	if a, c := count(id("id")...), count(id("id", "root")...); a != 0 || c != 1 {
		t.Error("the same command, another one:", a, c)
	}
	i := slices.IndexFunc(b.recent, func(s seenAlert) bool { return s.alert.Rule == "EDR-003" && s.p.Args[len(s.p.Args)-1] == "root" })
	if r := b.desk.handle(request{Do: "allow", Alert: b.recent[i].id, Similar: true}); !r.OK {
		t.Error(r.Error)
	}
	if n := count(id("id", "daemon")...); n != 0 {
		t.Error("a similar command:", n)
	}

	file := func(name string) int {
		b.now = b.now.Add(2 * time.Minute)
		return len(b.handle(write(10, 5, name)))
	}
	if file("/srv/cache/a.php") != 1 || !b.desk.handle(request{Do: "allow", Alert: b.number, Similar: true}).OK {
		t.Error("allow a file")
	}
	if a, c, d := file("/srv/cache/b.php"), file("/srv/cache/sub/b.php"), file("/srv/cache/b.jsp"); a != 0 || c != 1 || d != 1 {
		t.Error("the same folder, another folder, another kind:", a, c, d)
	}

	// The list is kept, and entries can be removed.
	m := &Memory{folder: b.Memory.folder, engine: b.g}
	if err := m.load(); err != nil || len(m.Allowed) != 3 || m.last != 3 {
		t.Fatal(err, m.Allowed)
	}
	if err := m.forget(3); err != nil || file("/srv/cache/c.php") != 1 {
		t.Error("forget:", err)
	}

	// After a restart of the sensor, nobody knows that a shell became the service.
	tree := func(events ...Event) string {
		n, p := NewTree(), (*Proc)(nil)
		for _, e := range events {
			p = n.Apply(inA(e))
		}
		return p.lineage()
	}
	run := []Event{fork(12, 10), exec(12, 10, "/bin/sh", "sh", "-c", "id"), exec(12, 10, "/usr/bin/id", "id")}
	node := exec(10, 1, "/usr/bin/node", "node", "s.js")
	for _, start := range [][]Event{{node}, {exec(10, 1, "/bin/sh", "sh"), node}, {exec(9, 1, "/bin/sh", "sh"), fork(10, 9), node}} {
		if got := tree(append(start, run...)...); got != "node > sh > id" {
			t.Error("chain from the service on:", got)
		}
	}
	if got := tree(exec(9, 1, "/bin/sh", "sh"), fork(10, 9), exec(10, 9, "/usr/bin/id", "id")); got != "sh > id" {
		t.Error("chain without a service:", got)
	}

	truncated := inA(exec(12, 10, "/usr/bin/id", "id"))
	truncated.Truncated = true
	b.handle(fork(12, 10), truncated)
	if r := b.desk.handle(request{Do: "allow", Alert: b.number}); !strings.Contains(r.Error, "too long") {
		t.Error("a command line that was cut:", r)
	}
}

func TestStat(t *testing.T) {
	line := func(state, start string) string {
		return "12 (a) S 1 (x) " + state + " 1 12 12 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 " + start + " 1000 1"
	}
	for _, tt := range []struct {
		stat  string
		start uint64
		want  byte
	}{
		{line("T", "500"), 5_004_000_000, 'T'}, {line("S", "501"), 5_009_999_999, 'S'}, {line("S", "900"), 5_004_000_000, 0}, {line("Z", "500"), 5_004_000_000, 0}, {"", 5, 0}, {"12 (x) T", 5, 0},
	} {
		got, err := parseStat(tt.stat, tt.start)
		if got != tt.want || (err != nil) != (tt.want == 0) {
			t.Errorf("%q %d: %q %v", tt.stat, tt.start, got, err)
		}
	}
	var l linux
	if _, err := l.state(uint32(os.Getpid()), 1); !errors.Is(err, errGone) {
		t.Error("another process with this number:", err)
	}
}

// The socket answers requests, and passes the output on.
func TestControl(t *testing.T) {
	folder := t.TempDir()
	c, err := listen(folder, -1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := listen(folder, -1); err == nil {
		t.Error("two sensors with one folder")
	}
	go func() {
		for r := range c.requests {
			r.reply <- reply{OK: r.Do == "kill", Error: "no", Message: fmt.Sprintf("%d %d %s%s %t %t %s", r.Hold, r.Alert, r.Container, r.Scope, r.Allow, r.Similar, r.Why)}
		}
	}()
	info, err := os.Stat(filepath.Join(folder, socketName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Error(info, err)
	}
	var out bytes.Buffer
	if err := ctlTo([]string{"-state", folder, "kill", "7", "-why", "a b", "-allow"}, &out); err != nil || out.String() != "done. 7 7  true false a b\n" {
		t.Errorf("%v %q", err, out.String())
	}
	if err := ctlTo([]string{"-state", folder, "release", "-allow", "7"}, &out); err == nil || err.Error() != "no" {
		t.Error(err)
	}
	if err := ctlTo([]string{"-state", t.TempDir(), "status"}, &out); err == nil || !strings.Contains(err.Error(), "-state") {
		t.Error(err)
	}

	c.hub.send([]byte("{\"n\":1}\n"))
	conn, err := net.Dial("unix", filepath.Join(folder, socketName))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(conn, `{"do":"watch"}`)
	d := json.NewDecoder(conn)
	var head watchHead
	if err := d.Decode(&head); err != nil || head.Next != 1 || head.Run == "" {
		t.Fatal(head, err)
	}
	for want := 1; want <= 2; want++ {
		var got struct{ N int }
		if err := d.Decode(&got); err != nil || got.N != want {
			t.Fatal(got, err)
		}
		if want == 1 {
			c.hub.send([]byte("{\"n\":2}\n"))
		}
	}
	for _, tt := range []struct {
		run         string
		after, next uint64
		lines       int
	}{{head.Run, 0, 1, 2}, {head.Run, 1, 2, 1}, {head.Run, 2, 3, 0}, {head.Run, 9, 3, 0}, {"other", 2, 1, 2}} {
		client, got, old := c.hub.join(tt.run, tt.after)
		if c.hub.leave(client); got.Next != tt.next || len(old) != tt.lines {
			t.Error(tt, got, len(old))
		}
	}
	line := []byte(strings.Repeat("x", 10000) + "\n")
	for range 3000 { // nobody reads: the sensor must not wait
		c.hub.send(line)
	}
	if c.hub.Lock(); c.hub.bytes > maxBacklog || len(c.hub.clients) != 0 {
		t.Error("backlog:", c.hub.bytes, len(c.hub.clients))
	}
	c.hub.Unlock()
}

func TestPrintable(t *testing.T) {
	var out bytes.Buffer
	(&Status{Holds: []*Hold{{ID: 1, Scope: "program", Reason: "x\x1b[2J", Chain: "a\u202eb", Args: []string{"\n"}}}, Allowed: []Allowed{{Rule: "EDR-001", Path: "/\x07"}}}).print(&out)
	if s := out.String(); strings.ContainsAny(s, "\x1b\x07\u202e") || strings.Count(s, "\n") != 11 {
		t.Errorf("%q", s)
	}
}

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Control answers questions and takes decisions through a socket in the state folder. There is no network:
// whoever can open that folder may decide. See docs/respond.md.
type Control struct {
	requests chan request
	hub      hub
}

type request struct {
	Do        string `json:"do"` // status, watch, pause, release, kill, allow or forget
	Hold      int    `json:"hold,omitempty"`
	All       bool   `json:"all,omitempty"` // release: everything that is paused
	Alert     uint64 `json:"alert,omitempty"`
	Container string `json:"container,omitempty"` // pause: the ID or its start, instead of an alert
	Scope     string `json:"scope,omitempty"`     // pause: program or container
	Allow     bool   `json:"allow,omitempty"`     // release: the alerts were false alarms
	Similar   bool   `json:"similar,omitempty"`   // allow: see Allowed
	Why       string `json:"why,omitempty"`
	Exception int    `json:"exception,omitempty"`
	Run       string `json:"run,omitempty"` // watch: only what came after this line of this run
	After     uint64 `json:"after,omitempty"`

	reply chan reply
}

type reply struct {
	OK      bool    `json:"ok"`
	Error   string  `json:"error,omitempty"`
	Message string  `json:"message,omitempty"`
	Status  *Status `json:"status,omitempty"`
}

// Status is what a person has to know at a glance.
type Status struct {
	Version  string    `json:"version"`
	Host     string    `json:"host"`
	Uptime   int       `json:"uptime_s"`
	Mode     string    `json:"mode"` // see Responder
	Level    string    `json:"level"`
	Events   uint64    `json:"events"`
	Lost     uint64    `json:"lost"`
	Alerts   uint64    `json:"alerts"`
	Disabled []string  `json:"disabled,omitempty"`
	Holds    []*Hold   `json:"holds"`
	Allowed  []Allowed `json:"allowed"`
}

const (
	socketName = "control.sock"
	maxClients = 32
	maxRequest = 1 << 16
	maxBacklog = 2 << 20 // bytes of earlier lines for those who begin to watch
)

// hub passes lines of the output on to everyone who watches.
type hub struct {
	sync.Mutex
	run     string // tells one run of the sensor from another
	number  uint64 // of the last line
	recent  [][]byte
	bytes   int
	clients map[chan []byte]bool
}

func (h *hub) send(line []byte) {
	line = slices.Clone(line)
	h.Lock()
	defer h.Unlock()
	h.number++
	h.recent, h.bytes = append(h.recent, line), h.bytes+len(line)
	for h.bytes > maxBacklog {
		h.bytes -= len(h.recent[0])
		h.recent = h.recent[1:]
	}
	for c := range h.clients {
		select {
		case c <- line:
		default: // too slow. It has to begin again, and the sensor must not wait
			delete(h.clients, c)
			close(c)
		}
	}
}

// watchHead is the first line for those who watch. The numbers of the lines after it count up from Next.
type watchHead struct {
	Type string `json:"type"` // "watch"
	Run  string `json:"run"`
	Next uint64 `json:"next"`
}

func (h *hub) join(run string, after uint64) (chan []byte, watchHead, [][]byte) {
	h.Lock()
	defer h.Unlock()
	c := make(chan []byte, 1000)
	if h.clients == nil {
		h.clients = map[chan []byte]bool{}
	}
	h.clients[c] = true
	old, first := h.recent, h.number-uint64(len(h.recent))+1
	if run == h.run && after >= first {
		skip := min(after-first+1, uint64(len(old)))
		old, first = old[skip:], first+skip
	}
	return c, watchHead{"watch", h.run, first}, slices.Clone(old)
}

func (h *hub) leave(c chan []byte) {
	h.Lock()
	defer h.Unlock()
	if h.clients[c] {
		delete(h.clients, c)
		close(c)
	}
}

// listen opens the socket. Members of the group may use it as well.
func listen(folder string, group int) (*Control, error) {
	name := filepath.Join(folder, socketName)
	if c, err := net.Dial("unix", name); err == nil {
		c.Close()
		return nil, fmt.Errorf("another sensor uses %s", folder)
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", name)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if group >= 0 {
		mode = 0o660
		if err := os.Chown(name, -1, group); err != nil {
			return nil, fmt.Errorf("the sensor has to be in the group %d to give it the socket: %w", group, err)
		}
	}
	if err := os.Chmod(name, mode); err != nil {
		return nil, err
	}
	c := &Control{requests: make(chan request), hub: hub{run: rand.Text()}}
	go c.serve(l)
	return c, nil
}

func (c *Control) serve(l net.Listener) {
	slots := make(chan struct{}, maxClients)
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Printf("warning: %v", err)
			time.Sleep(time.Second)
			continue
		}
		slots <- struct{}{}
		go func() {
			defer func() { conn.Close(); <-slots }()
			c.client(conn)
		}()
	}
}

func (c *Control) client(conn net.Conn) {
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, maxRequest)).ReadBytes('\n')
	if err != nil {
		return
	}
	var r request
	if err := json.Unmarshal(line, &r); err != nil {
		answer(conn, reply{Error: "no valid request: " + err.Error()})
		return
	}
	if r.Do == "watch" {
		c.watch(conn, r)
		return
	}
	r.reply = make(chan reply, 1)
	select {
	case c.requests <- r:
		answer(conn, <-r.reply)
	case <-time.After(10 * time.Second):
		answer(conn, reply{Error: "the sensor is too busy"})
	}
}

func answer(conn net.Conn, r reply) {
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	json.NewEncoder(conn).Encode(r)
}

func (c *Control) watch(conn net.Conn, r request) {
	lines, head, recent := c.hub.join(r.Run, r.After)
	defer c.hub.leave(lines)
	go func() { // notices that the client has gone
		conn.SetReadDeadline(time.Time{})
		io.Copy(io.Discard, conn)
		c.hub.leave(lines)
	}()
	first, _ := json.Marshal(head)
	recent = slices.Insert(recent, 0, append(first, '\n'))
	for _, line := range recent {
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(line); err != nil {
			return
		}
	}
	for line := range lines {
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(line); err != nil {
			return
		}
	}
}

// desk works on requests, in the goroutine of the engine.
type desk struct {
	*Responder
	*Memory
	status func() Status
}

func (d *desk) handle(r request) reply {
	switch r.Do {
	case "status":
		s := d.status()
		return reply{OK: true, Status: &s}
	case "pause":
		return d.pauseFor(r)
	case "release", "kill":
		if r.All && r.Do == "release" && !r.Allow {
			n := len(d.holds)
			for _, id := range slices.Sorted(maps.Keys(d.holds)) {
				if err := d.decide(id, false); err != nil {
					return reply{Error: err.Error()}
				}
			}
			return reply{OK: true, Message: fmt.Sprintf("%d released", n)}
		}
		h := d.holds[r.Hold]
		if h == nil {
			return reply{Error: fmt.Sprintf("nothing with the number %d is paused", r.Hold)}
		}
		if r.Do == "release" && r.Allow { // first: what goes on would raise the same alert
			if len(h.Kinds) == 0 {
				return reply{Error: "it was not paused because of an alert"}
			}
			for _, k := range h.Kinds {
				if err := d.allowed(k, 0, r); err != nil {
					return reply{Error: err.Error()}
				}
			}
		}
		if err := d.decide(r.Hold, r.Do == "kill"); err != nil {
			return reply{Error: err.Error()}
		}
	case "allow":
		s, err := d.find(r.Alert)
		if err == nil {
			err = d.allowed(s.kind, r.Alert, r)
		}
		if err != nil {
			return reply{Error: err.Error()}
		}
	case "forget":
		if err := d.forget(r.Exception); err != nil {
			return reply{Error: err.Error()}
		}
		d.report(Response{Action: "forgotten", By: "user", Message: fmt.Sprintf("exception %d was removed", r.Exception)})
	default:
		return reply{Error: fmt.Sprintf("unknown request %q", r.Do)}
	}
	return reply{OK: true}
}

func (d *desk) allowed(k alertKind, id uint64, r request) error {
	a, err := d.allow(k, r.Similar, r.Why)
	if err == nil {
		d.report(Response{Action: "allowed", By: "user", Alert: id, Message: fmt.Sprintf("exception %d for %s: %s", a.ID, a.Rule, a.Chain)})
	}
	return err
}

func (d *desk) pauseFor(r request) reply {
	scope, s, p := r.Scope, seenAlert{}, (*Proc)(nil)
	if r.Alert != 0 {
		var err error
		if s, err = d.find(r.Alert); err != nil {
			return reply{Error: err.Error()}
		}
		p = s.p
	} else {
		scope = "container"
		for _, q := range d.tree.procs {
			if len(r.Container) >= 4 && strings.HasPrefix(q.ContainerID, r.Container) {
				if p != nil && p.ContainerID != q.ContainerID {
					return reply{Error: "more than one container begins with " + r.Container}
				}
				p = q
			}
		}
		if p == nil {
			return reply{Error: fmt.Sprintf("no running container begins with %q; give at least 4 characters of its ID", r.Container)}
		}
	}
	if p.ContainerID == "" {
		return reply{Error: "only programs in containers are paused"}
	}
	if scope != "container" {
		scope = "program"
	}
	for _, h := range d.holds {
		if h.Scope == scope && h.about(p) {
			return reply{Error: fmt.Sprintf("it is paused already, see %d", h.ID)}
		}
	}
	h, err := d.pause(p, scope, "user", s)
	if h == nil {
		return reply{Error: err.Error()}
	}
	out := reply{OK: true, Message: fmt.Sprintf("%d: %d processes are paused", h.ID, len(h.Processes))}
	if err != nil {
		out.Message += ", but not all: " + err.Error()
	}
	return out
}

// --- the command line -------------------------------------------------------------------

const ctlUsage = `usage: mini-edr ctl [-state folder] command
  status                        what is paused, and what was allowed
  watch                         alerts and decisions as they come, one JSON object per line
  pause ALERT [-container]      pause the program that an alert is about, or its whole container
  pause CONTAINER               pause a container, by the start of its ID
  release NUMBER [-allow]       let it go on; -allow: it was a false alarm, do not report it again
  release all                   let everything go on
  kill NUMBER                   end it
  allow ALERT                   the alert was a false alarm
  forget NUMBER                 remove what was allowed
options for release and allow: -why "text", -similar (also with other arguments, and other files of that kind in the same folder)
`

func ctl(args []string) error { return ctlTo(args, os.Stdout) }

func ctlTo(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("ctl", flag.ExitOnError)
	f.Usage = func() { fmt.Fprint(os.Stderr, ctlUsage) }
	state := f.String("state", "/state", "")
	var r request
	flags := func() {
		f.BoolVar(&r.Allow, "allow", false, "")
		f.BoolVar(&r.Similar, "similar", false, "")
		f.StringVar(&r.Why, "why", "", "")
		f.BoolFunc("container", "", func(string) error { r.Scope = "container"; return nil })
	}
	flags()
	var words []string // options can come before and after them
	for f.Parse(args); f.NArg() > 0; f.Parse(args) {
		words, args = append(words, f.Arg(0)), f.Args()[1:]
	}
	if len(words) == 0 || len(words) > 2 {
		f.Usage()
		os.Exit(2)
	}
	r.Do = words[0]
	needs := map[string]bool{"pause": true, "release": true, "kill": true, "allow": true, "forget": true}
	if known := needs[r.Do] || r.Do == "status" || r.Do == "watch"; !known || needs[r.Do] != (len(words) == 2) {
		f.Usage()
		os.Exit(2)
	}
	if needs[r.Do] {
		n, err := strconv.ParseUint(words[1], 10, 63)
		switch {
		case r.Do == "release" && words[1] == "all":
			r.All = true
		case r.Do == "pause" && (err != nil || len(words[1]) >= 12):
			r.Container = words[1]
		case err != nil:
			return fmt.Errorf("%q is no number", words[1])
		default:
			r.Hold, r.Alert, r.Exception = int(n), n, int(n)
		}
	}
	conn, err := net.Dial("unix", filepath.Join(*state, socketName))
	if err != nil {
		return fmt.Errorf("no sensor answers; it has to run with -state: %w", err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(r); err != nil {
		return err
	}
	if r.Do == "watch" {
		_, err := io.Copy(stdout, conn)
		return err
	}
	var a reply
	if err := json.NewDecoder(conn).Decode(&a); err != nil {
		return err
	}
	if !a.OK {
		return errors.New(a.Error)
	}
	if a.Status != nil {
		a.Status.print(stdout)
	} else {
		fmt.Fprintln(stdout, strings.TrimSpace("done. "+a.Message))
	}
	return nil
}

// printable replaces control characters: the names of programs and files come from whoever attacks.
func printable(s string) string {
	return strings.Map(func(c rune) rune {
		if c < ' ' || c >= 0x7f && c < 0xa0 || c >= 0x202a && c <= 0x202e || c >= 0x2066 && c <= 0x2069 {
			return '?'
		}
		return c
	}, s)
}

func (s *Status) print(w io.Writer) {
	fmt.Fprintf(w, "mini-edr %s on %s, running for %s, %d alerts, %d of %d events lost\n", s.Version, printable(s.Host), time.Duration(s.Uptime)*time.Second, s.Alerts, s.Lost, s.Events)
	mode := "nothing is paused without asking"
	if s.Mode != "" {
		mode = fmt.Sprintf("alerts from %s on pause the %s", s.Level, s.Mode)
	}
	fmt.Fprintf(w, "%s\n\npaused: %d\n", mode, len(s.Holds))
	for _, h := range s.Holds {
		fmt.Fprintf(w, "  %d  %s in %s since %s, %d processes, by %s\n      %s\n      %s\n      %s\n", h.ID, h.Scope, h.Container, h.Since.Format(time.DateTime), len(h.Processes), h.By,
			printable(h.Reason), printable(h.Chain), printable(shorten(strings.Join(h.Args, " "), 300)))
	}
	fmt.Fprintf(w, "\nallowed: %d\n", len(s.Allowed))
	for _, a := range s.Allowed {
		fmt.Fprintf(w, "  %d  %s  %s  %s\n", a.ID, a.Rule, printable(a.Chain), printable(shorten(strings.TrimSpace(a.Command+" "+a.Path+" "+a.Dest+" "+a.Why), 300)))
	}
}

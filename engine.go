package main

import (
	"fmt"
	"hash/maphash"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxWritten  = 10000  // files remembered for each container
	maxFiles    = 200000 // and for all
	repeatAfter = time.Minute
	maxAlerts   = 100 // a minute, of the same container, rule, severity and technique
)

type containerPath struct{ container, path string }

// Engine keeps the state that the rules need and turns events into alerts.
type Engine struct {
	tree  *Tree
	sigma *Sigma
	intel *Intel
	now   func() time.Time

	containersOnly bool // no alerts for programs outside containers
	exceptions     []Exception
	allowed        []Exception // what the user called a false alarm, see learn.go
	suppressed     uint64      // alerts dropped because of an exception
	repeated       uint64      // alerts dropped because the same one was raised a moment ago
	limited        uint64      // alerts dropped because of maxAlerts

	// Files written by a service or its children, to notice when one is run.
	// The path is needed as well: for a script, exec reports its interpreter.
	byID   map[FileID]written
	byPath map[containerPath]written
	count  map[string]uint64        // files and renamed folders seen so far, by container
	order  map[string][]writtenFile // by container, so that one cannot push out the files of another

	started []started // oldest first

	emptied Event // the last file that was opened and emptied

	seen    map[string]map[string]time.Time // by container: alerts of the last minute, to drop repetitions
	crashes map[string][]time.Time          // by container and service
	looked  map[string]map[string]time.Time // by container and service: commands that show something about the machine
	burst   map[string]int                  // alerts of this minute, see maxAlerts
	minute  time.Time
	seed    maphash.Seed
}

type written struct {
	by        string // the service
	container string
	n         uint64 // its number in the container
}

type writtenFile struct {
	id  FileID
	key containerPath
	n   uint64
}

func NewEngine(s *Sigma, i *Intel) *Engine {
	return &Engine{tree: NewTree(), sigma: s, intel: i, now: time.Now, seed: maphash.MakeSeed(),
		byID: map[FileID]written{}, byPath: map[containerPath]written{}, order: map[string][]writtenFile{}, count: map[string]uint64{},
		seen: map[string]map[string]time.Time{}, crashes: map[string][]time.Time{}, looked: map[string]map[string]time.Time{}, burst: map[string]int{}}
}

// Handle returns the program an event belongs to, or nil if there is nothing to report.
func (g *Engine) Handle(e Event) (*Proc, []Alert) {
	var p *Proc
	if e.Type == evExec {
		p = g.tree.Apply(e)
	} else {
		p = g.tree.procs[e.PID]
		g.tree.Apply(e)
	}
	if p == nil || e.Type == evFork {
		return nil, nil
	}
	var late []Alert
	switch e.Type { // what has to be known even if nothing is reported
	case evSymlink:
		if p.Origin != "" {
			g.tree.names.linked(p.Container, e)
			g.faked(p, e)
		}
	case evFile:
		if e.Created {
			g.tree.names.created(p.Container, e)
		}
		if e.ByCall && g.emptied.PID == e.PID && g.emptied.ID == e.ID { // the kernel empties a file after opening it
			g.emptied = Event{}
			return nil, nil
		}
		if e.Emptied && !e.ByCall {
			g.emptied = e
		}
		g.remember(p, e)
		g.faked(p, e)
	case evRename:
		g.moved(p, e)
		g.faked(p, e)
		if late = g.checkStarted(p, e); e.Mode == modeFolder && late == nil { // only to know where its files are
			return nil, nil
		}
	case evExit:
		if crashSignals[e.Signal] == "" {
			return nil, nil
		}
	case evConnect:
		if e.Dest.Port() == 0 { // address selection in getaddrinfo, nothing is sent
			return nil, nil
		}
	}
	if p.Container == "" && g.containersOnly {
		return p, nil
	}

	var alerts []Alert
	switch e.Type {
	case evExec:
		if q := p.parent; q == nil || q.Container != p.Container { // a container starts
			g.forgetEnded()
		}
		written := g.checkWritten(p, e) // first: it can find out that p is no package manager
		alerts = slices.Concat(checkExec(p), written, g.checkLookingAround(p), g.sigma.CheckExec(p))
	case evFile:
		alerts = slices.Concat(checkFile(p, e), g.checkStarted(p, e), g.sigma.CheckFile(p, e))
		if e.Read && !e.Created {
			alerts = append(alerts, checkRead(p, e.Path)...)
		}
	case evRename:
		if e.Mode == modeFolder {
			alerts = late
			break
		} else if e.Mode == modeLink {
			alerts = checkLink(p, Event{From: "?", Path: e.Path}) // what it points to was checked when it was made
		} else {
			alerts = checkRename(p, e)
		}
		alerts = append(append(alerts, late...), g.sigma.CheckFile(p, e)...)
	case evRead:
		alerts = checkRead(p, e.Path)
	case evDelete:
		alerts = checkTraces(p, e.Path, "deleted")
	case evChmod:
		alerts = checkMode(p, e)
	case evSymlink:
		alerts = append(checkLink(p, e), g.checkStarted(p, e)...)
	case evTrace:
		alerts = checkTrace(p, g.tree.procs[e.Target])
	case evSocket:
		alerts = checkSocket(p, e)
	case evExit:
		alerts = g.crashed(p, e.Signal)
	case evConnect:
		alerts = append(checkConnect(p, e), g.sigma.CheckConnect(p, e)...)
		if m := g.intel.Lookup(e.Dest.Addr()); m != nil {
			alerts = append(alerts, Alert{Rule: "EDR-009", Severity: m.Severity, URL: m.Source,
				Reason: fmt.Sprintf("%s connected to %s, listed by %s (%s)", p.Image, e.Dest.Addr(), m.Name, m.Fetched)})
		}
	}
	return p, g.filter(p, e, alerts)
}

// filter drops known false alarms and repetitions, and adds the ATT&CK techniques.
func (g *Engine) filter(p *Proc, e Event, alerts []Alert) []Alert {
	var out []Alert
	now := g.now()
	seen := g.seen[p.Container]
	if seen == nil && len(alerts) > 0 {
		seen = map[string]time.Time{}
		g.seen[p.Container] = seen
	}
	for _, a := range alerts {
		known := func(x Exception) bool { return x.matches(a, p, e) }
		if slices.ContainsFunc(g.exceptions, known) || slices.ContainsFunc(g.allowed, known) {
			g.suppressed++
			continue
		}
		key := fmt.Sprint(p.ID(), " ", a.Rule, " ", a.Severity, " ", detail(a, e))
		switch e.Type {
		case evExec: // every program start is a new process, so here the command counts
			command := maphash.String(g.seed, strings.Join(p.Args, "\x00"))
			key = fmt.Sprint(a.Rule, " ", a.Severity, " ", p.Chain(), " ", command)
			if a.Rule == "EDR-006" { // "./run.sh" in another folder is another file
				key += " " + p.File + " " + p.Cwd
			}
		case evExit: // crashes are counted, not dropped
			key = p.ID()
		}
		if t, ok := seen[key]; ok && now.Sub(t) < repeatAfter {
			g.repeated++
			continue
		}
		if len(seen) >= 10000 {
			maps.DeleteFunc(seen, func(_ string, t time.Time) bool { return now.Sub(t) >= repeatAfter })
			if len(seen) >= 10000 {
				clear(seen)
			}
		}
		if a.Attack == nil {
			a.Attack = attack(a.Rule, p, e)
		}
		// Otherwise a flood of alerts could push the first ones out of a log of limited size.
		if now.Sub(g.minute) >= time.Minute {
			g.minute = now
			clear(g.burst)
		}
		b := fmt.Sprint(p.Container, " ", a.Rule, " ", a.Severity, " ", a.Attack)
		if g.burst[b]++; g.burst[b] > maxAlerts {
			g.limited++
			continue
		}
		seen[key] = now
		out = append(out, a)
	}
	return out
}

// detail says what makes an alert different from an earlier one of the same process and rule.
func detail(a Alert, e Event) string {
	switch {
	case e.Type == evConnect:
		return e.Dest.String()
	case a.Rule == "EDR-012" && strings.HasPrefix(e.Path, "/proc/"):
		return "/proc" // one alert for a walk through all processes
	case a.Rule == "EDR-005": // a build writes many files, but rarely in new places
		return path.Dir(e.Path) + "/*" + path.Ext(e.Path)
	case a.Severity != "low" || e.Type != evFile:
		return e.Path
	}
	return "" // once, whatever the file
}

// checkWritten notices that a file written by a service is run.
func (g *Engine) checkWritten(p *Proc, e Event) []Alert {
	names := g.tree.names.in(p.Container)
	by := g.byID[e.ID].by
	if by == "" {
		by = g.writer(p, names.places(p.Cwd, p.given).found, "")
	}
	if by != "" {
		p.written = true
		p.untrust() // a written file can have the name of a package manager
		return []Alert{{Rule: "EDR-006", Severity: "high", Reason: "a file written by " + by + " was run"}}
	}
	if q := p.Parent(); p.Installer && q != nil && q.installs {
		return nil
	}
	if p.Installer && p.command.module && g.ownModules(p) {
		p.untrust()
	}
	if p.command.given != "" {
		places := names.places(p.Cwd, p.command.given).found
		for _, end := range p.command.files(p) {
			if by = g.writer(p, places, end); by != "" && end == packageJSON {
				return []Alert{{Rule: "EDR-006", Severity: "low", Reason: "the package.json that names the script for " + p.Image + " was written by " + by}}
			} else if by != "" { // job runners do this too
				p.written = true
				p.untrust()
				return []Alert{{Rule: "EDR-006", Severity: "medium", Reason: "a script written by " + by + " was run with " + p.Image}}
			}
		}
		if p.byService {
			g.start(p, places)
		}
	}
	if p.renamed != "" {
		return []Alert{{Rule: "EDR-006", Severity: p.renamed, Reason: p.Image + " was started under another name that a service gave it: " + shorten(p.Link, 200), Attack: []string{"T1036.003"}}}
	}
	return nil
}

// writer returns the service that wrote one of the places, or "". What was written after a folder got another name is not there.
func (g *Engine) writer(p *Proc, places []place, end string) string {
	for _, at := range places {
		if w := g.byPath[containerPath{p.Container, at.path + end}]; w.by != "" && w.n < at.before {
			return w.by
		}
	}
	return ""
}

// started is a script that a service has just started. The interpreter needs some time before it opens it.
type started struct {
	p     *Proc
	files []string
	time  time.Time
}

const (
	maxStarted = 100
	untilRead  = 10 * time.Second // the interpreter can be stopped in the meantime
	untilPiped = time.Minute      // it waits until somebody writes to a named pipe
)

func (g *Engine) start(p *Proc, places []place) {
	s := started{p: p, time: g.now()}
	for _, at := range places[:min(5, len(places))] {
		for _, end := range p.command.files(p) {
			if end != packageJSON {
				s.files = append(s.files, at.path+end)
			}
		}
	}
	g.started = slices.DeleteFunc(g.started, func(old started) bool { return s.time.Sub(old.time) >= untilPiped || g.tree.procs[old.p.PID] != old.p })
	if len(g.started) >= maxStarted {
		g.started = g.started[1:]
	}
	g.started = append(g.started, s)
}

// checkStarted notices that a script is written after it was started, but before the interpreter reads it.
func (g *Engine) checkStarted(p *Proc, e Event) []Alert {
	if len(g.started) == 0 || p.Origin == "" || p.Installer || e.Path == "" {
		return nil
	}
	limit := untilRead
	if e.Pipe {
		limit = untilPiped
	}
	for i, s := range g.started {
		if s.p.Container == p.Container && s.p.PID != p.PID && g.tree.procs[s.p.PID] == s.p && g.now().Sub(s.time) < limit && slices.ContainsFunc(s.files, func(f string) bool {
			return f == e.Path || e.Type == evRename && e.Mode == modeFolder && strings.HasPrefix(f, e.Path+"/")
		}) {
			s.p.written = true
			s.p.untrust()
			g.started = slices.Delete(g.started, i, i+1)
			return []Alert{{Rule: "EDR-006", Severity: "medium", Reason: p.Origin + " put a script in place that had just been started with " + s.p.Image + ": " + shorten(e.Path, 200)}}
		}
	}
	return nil
}

// faked remembers that a service wrote, renamed or linked something with the name of a package manager.
// The name of a script is then no reason to trust it, wherever it is.
func (g *Engine) faked(p *Proc, e Event) {
	if p.Origin == "" || p.Installer || p.manager != "" || e.Type == evRead || isPython(p) && rePyCache.MatchString(e.Path) {
		return
	}
	for _, name := range fakes(e.Path) {
		if e.Type == evSymlink && slices.Contains(fakes(path.Base(e.From)), name) {
			continue // "npm" is a link to "npm-cli.js". If that is not the real one, it is known already
		}
		names := g.tree.names.open(p.Container)
		if names.fakes[name] {
			continue
		}
		names.fakes[name] = true
		var running []*Proc // first all, because the ones above tell which are part of it
		for _, q := range g.tree.procs {
			if q.Container == p.Container && q.Installer && q.under(func(up *Proc) bool { return up.manager == name }) {
				running = append(running, q)
			}
		}
		for _, q := range running {
			q.untrust()
		}
	}
}

// under tells whether p or a program above it is one that is looked for.
func (p *Proc) under(is func(*Proc) bool) bool {
	for q, i := p, 0; q != nil && i < maxDepth; q, i = q.parent, i+1 {
		if is(q) {
			return true
		}
	}
	return false
}

// ownModules tells whether a service put modules where Python looks first when it is started with -m.
func (g *Engine) ownModules(p *Proc) bool {
	module := func(container, file string) bool {
		return container == p.Container && path.Dir(file) == p.Cwd && reModule.MatchString(file)
	}
	for key := range g.byPath {
		if module(key.container, key.path) {
			return true
		}
	}
	if names := g.tree.names.in(p.Container); names != nil {
		for name := range names.links {
			if module(p.Container, name) {
				return true
			}
		}
	}
	return false
}

var reModule = regexp.MustCompile(`\.(pyc?|so)$`)

// untrust takes back what the name of a program or script allows it to do.
func (p *Proc) untrust() {
	p.manager, p.Installer, p.installs = "", false, false
	if reService.MatchString(p.Image) {
		p.Service, p.Origin = true, p.Image
	}
}

func (g *Engine) remember(p *Proc, e Event) {
	key := containerPath{p.Container, e.Path}
	if p.Origin == "" || p.Installer {
		// Someone else replaced the file, or the inode number was used again.
		delete(g.byID, e.ID)
		delete(g.byPath, key)
		return
	}
	id, name := g.byID[e.ID], g.byPath[key]
	old := func(w written) bool {
		return w.by == "" || w.container == p.Container && g.count[p.Container]-w.n > maxWritten/2
	}
	if old(id) || key.path != "" && old(name) { // else it stays known for long enough
		g.add(e.ID, key, p.Origin)
	}
}

func (g *Engine) add(id FileID, key containerPath, by string) {
	c := key.container
	g.count[c]++
	n := g.count[c]
	g.byID[id] = written{by, c, n}
	if key.path != "" { // empty: too long for the kernel side
		g.byPath[key] = written{by, c, n}
	}
	g.order[c] = append(g.order[c], writtenFile{id, key, n})
	if len(g.order[c]) > maxWritten {
		g.forget(c, 1)
	}
	if len(g.byID) > maxFiles { // from the container with the most
		for other := range g.order {
			if len(g.order[other]) > len(g.order[c]) {
				c = other
			}
		}
		g.forget(c, len(g.order[c])/2+1)
	}
}

// forget drops the n oldest files of a container.
func (g *Engine) forget(container string, n int) {
	for _, w := range g.order[container][:n] {
		if x := g.byID[w.id]; x.n == w.n && x.container == container { // not written again since
			delete(g.byID, w.id)
		}
		if g.byPath[w.key].n == w.n {
			delete(g.byPath, w.key)
		}
	}
	g.order[container] = g.order[container][n:]
}

// forgetEnded drops the files of containers without a running program: the inode numbers are used again.
func (g *Engine) forgetEnded() {
	alive := map[string]bool{}
	for _, p := range g.tree.procs {
		alive[p.Container] = true
	}
	for c := range g.order {
		if !alive[c] {
			g.forget(c, len(g.order[c]))
			delete(g.order, c)
			delete(g.count, c)
		}
	}
	for c := range g.tree.names.of {
		if !alive[c] {
			g.tree.names.close(c)
		}
	}
	maps.DeleteFunc(g.count, func(c string, _ uint64) bool { return !alive[c] }) // also for those with links only
	maps.DeleteFunc(g.seen, func(c string, _ map[string]time.Time) bool { return !alive[c] })
}

// moved keeps track of a file written by a service when it gets another name.
// The old name stays: it still exists after a hard link or a failed rename.
func (g *Engine) moved(p *Proc, e Event) {
	if e.Mode == modeLink || e.Mode == modeFolder { // only files are written, but their numbers are used again
		if p.Origin != "" && !(p.Installer && e.Mode == modeFolder) {
			g.count[p.Container]++ // to know what was written before
			g.tree.names.moved(p.Container, e, g.count[p.Container])
		}
		return
	}
	to := containerPath{p.Container, e.Path}
	by := g.byID[e.ID].by
	if by == "" {
		by = g.byPath[containerPath{p.Container, e.From}].by
	}
	switch {
	case by != "":
		if e.Path != "" && g.byPath[to].by == "" {
			g.add(e.ID, to, by)
		}
	case p.Origin == "" || p.Installer:
		delete(g.byPath, to) // the file that had this name is gone. A service could ask for a rename that is refused
	}
	if p.Origin != "" {
		g.tree.names.moved(p.Container, e, g.count[p.Container])
	}
}

// crashed reports a service that ended because of a memory error or a failed
// check. Exploits often need several attempts, so repeated crashes count more.
func (g *Engine) crashed(p *Proc, signal uint32) []Alert {
	if p.Origin == "" {
		return nil
	}
	out := []Alert{{Rule: "EDR-011", Severity: "medium", Reason: actor(p) + " crashed (" + crashSignals[signal] + ")"}}
	key, now := p.Container+" "+p.Origin, g.now()
	recent := slices.DeleteFunc(g.crashes[key], func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if recent = append(recent, now); len(recent) >= 3 {
		out[0].Severity = "high"
		out[0].Reason = fmt.Sprintf("%s crashed (%s), %d crashes within a minute", actor(p), crashSignals[signal], len(recent))
		recent = nil // count again
	}
	if len(g.crashes) >= 10000 {
		clear(g.crashes)
	}
	g.crashes[key] = recent
	return out
}

const manyCommands = 5

// checkLookingAround notices that a service runs several different commands that show
// something about the machine, within a minute.
func (g *Engine) checkLookingAround(p *Proc) []Alert {
	if p.Origin == "" || p.Installer || !lookAround[p.Image] {
		return nil
	}
	key, now := p.Container+" "+p.Origin, g.now()
	recent := g.looked[key]
	if recent == nil {
		if len(g.looked) >= 10000 {
			clear(g.looked)
		}
		recent = map[string]time.Time{}
		g.looked[key] = recent
	}
	maps.DeleteFunc(recent, func(_ string, t time.Time) bool { return now.Sub(t) >= time.Minute })
	if recent[p.Image] = now; len(recent) < manyCommands {
		return nil
	}
	names := slices.Sorted(maps.Keys(recent))
	delete(g.looked, key) // count again
	return []Alert{{Rule: "EDR-028", Severity: "medium", Reason: fmt.Sprintf("%s ran %d commands within a minute that show something about the machine: %s", p.Origin, len(names), strings.Join(names, ", "))}}
}

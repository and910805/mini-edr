package main

import (
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Names remembers what services renamed and linked, so that a program or a script cannot hide behind a new name.
// The kernel tells which file a program was started from, but not what that file was called before,
// and nothing about scripts and programs that are only arguments of another one.
//
// Most of these events come before the kernel decides, so a rename can have been refused, and nobody reports that
// a link was removed. What is remembered here is therefore only one possibility: it can add suspicion, never remove it.
type Names struct {
	of    map[string]*names // by container
	bytes int
}

const (
	maxNameBytes = 4 << 20  // remembered for each container
	maxAllBytes  = 64 << 20 // and for all
	maxLookups   = 2000     // for one path
	maxPlaces    = 200
	maxSources   = 50 // earlier names of one folder
	maxDepthPath = 48 // folders above a file, more are not reported. See collect() on the kernel side
)

type names struct {
	links   map[string]symlink
	folders map[string][]source // what a folder was called before, oldest first
	files   map[string]earlier  // the first name of a program that was renamed or has a hard link, by path
	first   map[FileID]string   // and by number
	fakes   map[string]bool     // package managers that a service wrote, or changed
	order   []named             // of links, folders and files, oldest first
	numbers []FileID            // of first. Apart from the others: links cost nothing, so they must not push these out
	bytes   int
	dropped bool // some names were forgotten, because there were too many
}

type symlink struct {
	to       string   // as it was given
	was      []string // what it can lead to as well: another link had this name. If two are exchanged, one event comes after the other
	more     bool     // and to other places, which are not known any more or too long
	replaced bool     // something else was renamed to this name if the kernel allowed it, or it is a name of the system
}

type earlier struct {
	name     string
	replaced bool // there is another file with this name now
}

type source struct {
	from string
	time uint64 // files that services wrote before have a lower number
}

type named struct {
	kind byte // l, d or f: a link, folder or file
	path string
	from string // of a folder
}

// The memory for one entry of each kind.
func (s symlink) size(name string) (n int) {
	for _, x := range s.was {
		n += len(x)
	}
	return n + len(name) + len(s.to) + 100
}
func (s source) size(name string) int  { return len(name) + len(s.from) + 100 }
func (e earlier) size(name string) int { return len(name) + len(e.name) + 100 }

// place is where a file can be. If a folder got another name, only what was written earlier moved with it.
type place struct {
	path   string
	before uint64
}

func NewNames() *Names { return &Names{of: map[string]*names{}} }

// in returns what is known about a container, or nil.
func (n *Names) in(container string) *names { return n.of[container] }

func (n *Names) open(container string) *names {
	c := n.of[container]
	if c == nil {
		c = &names{links: map[string]symlink{}, folders: map[string][]source{}, files: map[string]earlier{}, first: map[FileID]string{}, fakes: map[string]bool{}}
		n.of[container] = c
	}
	return c
}

// close forgets a container.
func (n *Names) close(container string) {
	if c := n.of[container]; c != nil {
		n.bytes -= c.bytes
		delete(n.of, container)
	}
}

// grown counts the memory for a new entry, or for a change, and forgets old ones if that is too much.
func (n *Names) grown(c *names, size int, new ...named) {
	c.order = append(c.order, new...)
	c.bytes, n.bytes = c.bytes+size, n.bytes+size
	for len(c.order) > maxWritten || c.bytes > maxNameBytes && len(c.order) > 0 {
		n.forget(c, 1)
	}
	if n.bytes > maxAllBytes { // from the container with the most
		for _, other := range n.of {
			if other.bytes > c.bytes {
				c = other
			}
		}
		n.forget(c, (len(c.order)+1)/2)
		n.forgetNumbers(c, (len(c.numbers)+1)/2)
	}
}

func (n *Names) forget(c *names, count int) {
	for _, x := range c.order[:count] {
		size := 0
		switch x.kind {
		case 'l':
			size = c.links[x.path].size(x.path)
			delete(c.links, x.path)
		case 'f':
			size = c.files[x.path].size(x.path)
			delete(c.files, x.path)
		case 'd':
			sources := c.folders[x.path]
			i := slices.IndexFunc(sources, func(s source) bool { return s.from == x.from })
			if i < 0 { // dropped by moved, which counted that
				continue
			}
			size = sources[i].size(x.path)
			if c.folders[x.path] = slices.Delete(sources, i, i+1); len(sources) == 1 {
				delete(c.folders, x.path)
			}
		}
		c.bytes, n.bytes, c.dropped = c.bytes-size, n.bytes-size, true
	}
	c.order = c.order[count:]
}

func (n *Names) forgetNumbers(c *names, count int) {
	for _, id := range c.numbers[:count] {
		if name, known := c.first[id]; known {
			delete(c.first, id)
			c.bytes, n.bytes, c.dropped = c.bytes-len(name)-100, n.bytes-len(name)-100, true
		}
	}
	c.numbers = c.numbers[count:]
}

func (n *Names) setLink(c *names, name string, s symlink) {
	if s.was = slices.DeleteFunc(s.was, func(x string) bool { return x == "" || x == s.to }); len(s.was) > 4 {
		s.was, s.more = s.was[len(s.was)-4:], true
	}
	old, known := c.links[name]
	c.links[name] = s
	if known {
		n.grown(c, s.size(name)-old.size(name))
	} else {
		n.grown(c, s.size(name), named{kind: 'l', path: name})
	}
}

// linked remembers a symbolic link.
func (n *Names) linked(container string, e Event) {
	if e.Path != "" {
		c := n.open(container)
		old := c.links[e.Path]
		n.setLink(c, e.Path, symlink{e.To, old.before(), old.more || e.To == "", reSystem.MatchString(e.Path + "/")})
	}
}

// before returns what a link led to, after the names in earlier.
func (s symlink) before(earlier ...string) (was []string) {
	for _, x := range slices.Concat(earlier, s.was, []string{s.to}) {
		if !slices.Contains(was, x) {
			was = append(was, x)
		}
	}
	return was
}

// moved remembers what had another name before. time is the number of files that services have written so far.
func (n *Names) moved(container string, e Event, time uint64) {
	if e.From == "" || e.From == e.Path {
		return
	}
	system := reSystem.MatchString(e.Path + "/")
	switch c := n.open(container); {
	case e.Mode == modeLink:
		if link, known := c.links[e.From]; known && e.Path != "" {
			old := c.links[e.Path]
			n.setLink(c, e.Path, symlink{link.to, old.before(link.was...), old.more || link.more, link.replaced || system})
		}
	case e.Mode == modeFolder:
		if e.Path == "" || system {
			return
		}
		sources, s := c.folders[e.Path], source{e.From, time}
		if i := slices.IndexFunc(sources, func(s source) bool { return s.from == e.From }); i >= 0 {
			c.folders[e.Path] = append(slices.Delete(sources, i, i+1), s)
			return
		}
		size := s.size(e.Path)
		if len(sources) >= maxSources { // a job runner that swaps a folder. Its entry in order stays, and does nothing
			size -= sources[0].size(e.Path)
			sources = slices.Delete(sources, 0, 1)
		}
		c.folders[e.Path] = append(sources, s)
		n.grown(c, size, named{'d', e.Path, e.From})
	default:
		if link, known := c.links[e.Path]; known {
			link.replaced = true
			c.links[e.Path] = link
		}
		first := c.first[e.ID]
		if first == "" {
			first = e.From
			if old := c.files[e.From]; old.name != "" && !old.replaced {
				first = old.name
			}
		}
		// Others are not worth it: some package managers link every file of a package.
		if !tellsMore(path.Base(first)) && !(reSystem.MatchString(first) && !system) {
			return
		}
		if c.first[e.ID] == "" {
			c.first[e.ID] = first
			c.numbers = append(c.numbers, e.ID)
			n.grown(c, len(first)+100)
			if len(c.numbers) > maxWritten {
				n.forgetNumbers(c, 1)
			}
		}
		if old, known := c.files[e.Path]; e.Path != "" && !(known && !old.replaced && tellsMore(path.Base(old.name))) {
			now := earlier{name: first}
			c.files[e.Path] = now
			if known {
				n.grown(c, now.size(e.Path)-old.size(e.Path))
			} else {
				n.grown(c, now.size(e.Path), named{kind: 'f', path: e.Path})
			}
		}
	}
}

// created notes that there is a new file. What had this name before can be in a folder that was renamed since.
func (n *Names) created(container string, e Event) {
	c := n.of[container]
	if c == nil {
		return
	}
	if name, known := c.first[e.ID]; known { // the number was used again
		delete(c.first, e.ID)
		c.bytes, n.bytes = c.bytes-len(name)-100, n.bytes-len(name)-100
	}
	if link, known := c.links[e.Path]; known {
		link.replaced = true
		c.links[e.Path] = link
	}
	if file, known := c.files[e.Path]; known {
		file.replaced = true
		c.files[e.Path] = file
	}
}

// original returns the first name of a program that was renamed or has a hard link, or "".
// The path is needed as well: the first change of a file in an image gives it another number.
func (c *names) original(id FileID, exe string) string {
	if c == nil {
		return ""
	}
	if file := c.files[exe]; c.first[id] == "" && !file.replaced {
		return file.name
	}
	return c.first[id]
}

// program returns the file that a path leads to if it is a program, by its first name, and whether a service had a part in that.
func (c *names) program(cwd, file string) (name string, byService, unclear bool) {
	at := c.places(cwd, file)
	for _, p := range at.found {
		q := p.path
		if c != nil && c.files[q].name != "" {
			q = c.files[q].name
		}
		if name == "" || tellsMore(path.Base(q)) {
			name = q
		}
		if tellsMore(path.Base(q)) {
			break
		}
	}
	return name, name != at.given, at.unclear || c != nil && c.dropped && !reSystem.MatchString(at.given)
}

// --- following a path -------------------------------------------------------------------

type route struct {
	given   string  // the path without "..", and with the usual names of folders
	found   []place // where the file can be, the most likely place first
	follows bool    // there is a link on the way that a service made
	unclear bool    // it can also be somewhere else
	hidden  bool    // nobody can tell: too many links or folders, or a folder of another process. Then it is unclear, too
}

type walk struct {
	*names
	route
	cwd     string
	lookups int
}

var (
	reProcFolder = regexp.MustCompile(`^/proc/(self|\d+)(/task/\d+)?/(root|cwd|fd/\d+)$`)
	// Links in every system.
	usualLinks = map[string]string{"/var/run": "/run", "/dev/fd": "/proc/self/fd", "/proc/thread-self": "/proc/self/task/1"}
)

// places finds out where a path leads to, like the kernel does. A link can be gone, so the path without it counts as well.
func (c *names) places(cwd, file string) route {
	file = under(cwd, file)
	if !path.IsAbs(file) { // the folder is not known
		return route{given: file, found: []place{{file, math.MaxUint64}}, unclear: true}
	}
	w := walk{names: c, cwd: cwd}
	w.from("/", file, 0)
	if w.hidden { // then at least as it is written
		w.unclear = true
		if clean := path.Clean(file); !slices.ContainsFunc(w.found, func(p place) bool { return p.path == clean }) {
			w.found = append(w.found, place{clean, math.MaxUint64})
		}
	}
	return w.route
}

// under returns the whole path of a file, without following it.
func under(cwd, file string) string {
	if path.IsAbs(file) || file == "" || cwd == "" {
		return file
	}
	return cwd + "/" + file
}

func (w *walk) from(folder, rest string, links int) {
	at, later := w.folder(folder), []func(){}
	for rest != "" && !w.hidden {
		part, after, _ := strings.Cut(rest, "/")
		rest = after
		switch part {
		case "", ".":
			continue
		case "..":
			at = w.folder(path.Dir(at[0].path))
			continue
		}
		at = w.enter(at, part)
		if to := usualLinks[at[0].path]; to != "" {
			at = w.folder(to)
		} else if m := reProcFolder.FindStringSubmatch(at[0].path); strings.HasPrefix(at[0].path, "/proc/") && m != nil {
			switch {
			case m[3] == "root":
				at = w.folder("/")
			case m[3] == "cwd" && m[1] == "self" && w.cwd != "":
				at = w.folder(w.cwd)
			case strings.Trim(rest, "/") != "" || m[3] == "cwd": // an open file alone is not hidden, but known to be one
				w.hidden = true
			}
		}
		if w.names == nil || len(w.links) == 0 {
			continue
		}
		for _, p := range at { // the link can have been made before the folder got its name
			link, ok := w.links[p.path]
			if !ok {
				continue
			}
			w.follows = true
			if links >= 40 { // the kernel gives up then too
				w.hidden = true
				break
			}
			w.unclear = w.unclear || link.more
			start, left := path.Dir(at[0].path), rest
			follow := func(to string) {
				if to == "" { // too long
				} else if path.IsAbs(to) {
					w.from("/", to+"/"+left, links+1)
				} else {
					w.from(start, to+"/"+left, links+1)
				}
			}
			if !link.replaced {
				follow(link.to)
			}
			later = append(later, func() { // less likely than the file that has this name now
				if link.replaced {
					follow(link.to)
				}
				for _, to := range link.was {
					follow(to)
				}
			})
		}
	}
	if links == 0 {
		w.given = at[0].path
	}
	w.found = append(w.found, at...)
	for _, f := range later {
		f()
	}
}

// folder returns the places of a path without links.
func (w *walk) folder(name string) []place {
	at := []place{{"/", math.MaxUint64}}
	if w.names == nil || len(w.folders) == 0 {
		at[0].path = name
		return at
	}
	for _, part := range strings.Split(name, "/") {
		if part != "" {
			at = w.enter(at, part)
		}
	}
	return at
}

// enter goes one name further, also under the names that the folder had before.
func (w *walk) enter(at []place, part string) []place {
	for i := range at {
		at[i].path = strings.TrimSuffix(at[i].path, "/") + "/" + part
	}
	if w.lookups += len(at); w.lookups > maxLookups || len(at) > maxPlaces || len(at[0].path) > pathSize || strings.Count(at[0].path, "/") > maxDepthPath {
		w.hidden = true
		return at
	}
	if w.names == nil || len(w.folders) == 0 {
		return at
	}
	for i := 0; i < len(at); i++ {
		sources := w.folders[at[i].path]
		if len(sources) >= maxSources {
			w.unclear = true
		}
		for _, s := range slices.Backward(sources) { // the last name first
			w.lookups++
			known := func(p place) bool { return p.path == s.from && p.before >= s.time }
			if s.time >= at[i].before || slices.ContainsFunc(at, known) {
				continue
			}
			if len(at) >= maxPlaces {
				w.hidden = true
				return at
			}
			at = append(at, place{s.from, s.time})
		}
	}
	return at
}

// --- package managers that are not the real ones ----------------------------------------

var (
	reFakeName   = regexp.MustCompile(`^([a-z]+?)(-cli)?-?[0-9]*(\.[0-9.]+)?$`)
	reFakeModule = regexp.MustCompile(`/(venv|ensurepip)(\.pyc?|/__(main|init)__\.pyc?|/__pycache__/[^/]*)$`)
	// What the files of a package manager are called. "npm.log" and "composer.json" are none.
	managerFiles = map[string]*regexp.Regexp{}
)

func init() {
	for names, files := range map[string]string{"npm npx yarn yarnpkg pnpm pnpx": `\.[cm]?js$`, "pip uv poetry": `\.(pyc?|so)$`, "gem bundle bundler": `\.rb$`, "composer": `\.(php|phar)$`, "bun deno": `^$`} {
		for name := range strings.FieldsSeq(names) {
			managerFiles[name] = regexp.MustCompile(files)
		}
	}
}

// fakes returns the package managers that a file belongs to by its path: "npm" for "/srv/npm/index.js", "/srv/npm-cli.js" and "/srv/npm".
func fakes(file string) (out []string) {
	last := path.Base(file)
	for part := range strings.SplitSeq(file, "/") {
		name := part
		if ext := path.Ext(part); part == last && !reAddedVersion.MatchString(ext) {
			name = strings.TrimSuffix(part, ext)
		}
		word := name[:len(name)-len(strings.TrimLeft(name, "abcdefghijklmnopqrstuvwxyz"))] // looked up first, because this runs for every file that is written
		if installers[word] && reFakeName.MatchString(name) && (name == last || managerFiles[word].MatchString(last)) {
			out = append(out, word)
		}
	}
	if strings.Contains(file, "/venv") || strings.Contains(file, "/ensurepip") {
		if m := reFakeModule.FindStringSubmatch(file); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// --- interpreters -----------------------------------------------------------------------

// command is what a shell or an interpreter was told to run, as in "python3 -u file argument".
type command struct {
	options []string // in front of the script, without their values
	before  []string // the same with their values
	given   string   // the file, folder or module as it was given. Empty for code in the arguments, and if there is none
	script  string   // where that leads to
	unclear bool     // it can also lead to something else
	hidden  bool     // where it leads to is not known, see route
	module  bool     // of Python
	rest    []string // the arguments of the script
}

// commandOf reads the arguments of p. Programs that are no shell or interpreter have no command.
func commandOf(p *Proc) (c command) {
	if !shells[p.Image] && !reService.MatchString(p.Image) {
		return c
	}
	args := p.Args
	if p.called != "" {
		args = append([]string{p.called}, args[min(1, len(args)):]...)
	}
	// "busybox sh file". Whoever starts a program can choose its first argument, so the file counts.
	for len(args) > 1 && isMulticall(path.Base(args[0])) && shells[p.Image] && (p.seeded || isMulticall(path.Base(p.real))) {
		args = args[1:]
	}
	i := slices.IndexFunc(valueOptions, func(v optionWithValue) bool { return v.program.MatchString(p.Image) })
	for n := 1; n < len(args); n++ {
		a := args[n]
		python := []string(nil)
		if isPython(p) {
			python = rePythonOption.FindStringSubmatch(a)
		}
		switch {
		case shells[p.Image] && len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "c"):
			c.options = append(c.options, a)
			for _, a := range args[n+1:] { // what follows is a command, not a file, but there can be more options in between
				if a == "--" || !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
					break
				}
				c.options = append(c.options, a)
			}
			return c
		case python != nil && python[1] == "c":
			c.options = append(c.options, a)
			return c
		case python != nil && python[1] == "m":
			c.options, c.module, c.before = append(c.options, a), true, args[1:n+1]
			name := python[2]
			if name == "" && n+1 < len(args) {
				n++
				name = args[n]
			}
			c.given, c.rest = under(p.Cwd, strings.ReplaceAll(name, ".", "/")), args[n+1:]
			return c
		case !strings.HasPrefix(a, "-") && !(shells[p.Image] && strings.HasPrefix(a, "+")):
			c.before, c.given, c.rest = args[1:n], under(p.Cwd, a), args[n+1:]
			return c
		}
		c.options = append(c.options, a)
		if i >= 0 && valueOptions[i].option.MatchString(a) {
			n++
		}
	}
	return c
}

const packageJSON = "/package.json" // of a folder that is given to node. It names the script

// files returns what can follow the name of the script in the name of the file with the code.
func (c command) files(p *Proc) []string {
	switch {
	case isPython(p):
		return []string{"", "/__main__.py", "/__main__.pyc", ".py", ".pyc", "/__init__.py", "/__init__.pyc"}
	case strings.HasPrefix(p.Image, "node"):
		return []string{"", ".js", ".node", "/index.js", packageJSON}
	}
	return []string{""}
}

// harmless tells whether the options in front of the script are known, and none can run other code. Behind an
// option with code, or with a value that is not known here, the word that looks like the script can be anything.
func (c command) harmless(p *Proc) bool {
	if c.script == "" || c.unclear && !p.seeded || strings.HasPrefix(c.script, "/proc/") || strings.HasPrefix(c.script, "/dev/") ||
		p.Truncated && len(c.rest) == 0 { // the name of the script itself can be cut
		return false
	}
	before := ""
	for _, a := range c.before {
		before += a + "\x00"
	}
	return slices.ContainsFunc(harmlessOptions, func(h optionsOf) bool {
		return h.program.MatchString(p.Image) && h.options.MatchString(before)
	})
}

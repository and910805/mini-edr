package main

import (
	"embed"
	"fmt"
	"hash/maphash"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/runreveal/sigmalite"
)

// Unmodified copies of the SigmaHQ rules below rules/linux,
// licensed under the Detection Rule License 1.1 (sigma/LICENSE.Detection.Rules.md).
//
//go:embed sigma/rules/*/*.yml
var sigmaFS embed.FS

//go:embed sigma/COMMIT
var sigmaCommit string

// The Sigma fields this sensor can fill in.
var sigmaFields = map[string]map[string]bool{
	"process_creation":   set("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User"),
	"file_event":         set("Image", "TargetFilename", "User"),
	"network_connection": set("Image", "DestinationIp", "DestinationPort", "Initiated", "User"),
}

type sigmaRule struct {
	*sigmalite.Rule
	url    string
	attack []string
}

type Sigma struct {
	rules   map[string][]sigmaRule // by category
	skipped []string               // "file: reason"
	starts  map[uint64][]Alert     // results for recent program starts: many programs are started again and again
	seed    maphash.Seed
}

// LoadSigma reads the embedded rules. A rule that needs a field the sensor does
// not have is skipped: with the field missing, its filters would never apply.
func LoadSigma() (*Sigma, error) {
	files, err := fs.Glob(sigmaFS, "sigma/rules/*/*.yml")
	if err != nil {
		return nil, err
	}
	s := &Sigma{rules: map[string][]sigmaRule{}, starts: map[uint64][]Alert{}, seed: maphash.MakeSeed()}
	for _, f := range files {
		data, err := sigmaFS.ReadFile(f)
		if err != nil {
			return nil, err
		}
		name, category := path.Base(f), path.Base(path.Dir(f))
		r, err := sigmalite.ParseRule(data)
		if err != nil {
			s.skipped = append(s.skipped, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if missing := unknownField(r.Detection.Expr, sigmaFields[category]); missing != "" {
			s.skipped = append(s.skipped, name+": needs "+missing)
			continue
		}
		r.Detection.Expr = precompile(r.Detection.Expr)
		s.rules[category] = append(s.rules[category],
			sigmaRule{r, "https://github.com/SigmaHQ/sigma/blob/" + strings.TrimSpace(sigmaCommit) + "/rules/linux/" + category + "/" + name, sigmaAttack(r.Tags)})
	}
	return s, nil
}

func unknownField(e sigmalite.Expr, known map[string]bool) string {
	var list []sigmalite.Expr
	switch e := e.(type) {
	case *sigmalite.NamedExpr:
		list = []sigmalite.Expr{e.X}
	case *sigmalite.NotExpr:
		list = []sigmalite.Expr{e.X}
	case *sigmalite.AndExpr:
		list = e.X
	case *sigmalite.OrExpr:
		list = e.X
	case *sigmalite.SearchAtom:
		if !known[e.Field] {
			return strconv.Quote(e.Field)
		}
	default:
		return fmt.Sprintf("%T", e)
	}
	for _, x := range list {
		if f := unknownField(x, known); f != "" {
			return f
		}
	}
	return ""
}

// pattern replaces a condition with the modifier "re". The library would compile
// the regular expression again for every event.
type pattern struct {
	field string
	any   []*regexp.Regexp
}

func (c pattern) ExprMatches(e *sigmalite.LogEntry, _ *sigmalite.MatchOptions) bool {
	text, ok := e.Fields[c.field]
	return ok && slices.ContainsFunc(c.any, func(re *regexp.Regexp) bool { return re.MatchString(text) })
}

func precompile(e sigmalite.Expr) sigmalite.Expr {
	switch e := e.(type) {
	case *sigmalite.NamedExpr:
		e.X = precompile(e.X)
	case *sigmalite.NotExpr:
		e.X = precompile(e.X)
	case *sigmalite.AndExpr:
		for i, x := range e.X {
			e.X[i] = precompile(x)
		}
	case *sigmalite.OrExpr:
		for i, x := range e.X {
			e.X[i] = precompile(x)
		}
	case *sigmalite.SearchAtom:
		if len(e.Modifiers) == 1 && e.Modifiers[0] == "re" {
			c := pattern{field: e.Field}
			for _, p := range e.Patterns {
				c.any = append(c.any, regexp.MustCompile(p)) // checked by ParseRule
			}
			return c
		}
	}
	return e
}

func (s *Sigma) Len() int {
	n := 0
	for _, r := range s.rules {
		n += len(r)
	}
	return n
}

// Has tells whether a rule was loaded, named as in the alerts: "sigma:<id>".
func (s *Sigma) Has(rule string) bool {
	for _, rules := range s.rules {
		for _, r := range rules {
			if "sigma:"+r.ID == rule {
				return true
			}
		}
	}
	return false
}

// These two rules look for certain words in the command of a shell below a web server or Java, for
// example "python" or "curl ". Their level is high, but services run such commands every day.
var shellBelow = set(
	"818f7b24-0fba-4c49-a073-8b755573b9c7", // Suspicious Web Server Child Process
	"d292e0af-9a18-420c-9525-ec0ac3936892") // Suspicious Java Children Processes

// Programs that start others for the system or for a person.
var starters = set("docker-init", "catatonit", "s6-svscan", "s6-supervise", "s6-linux-init", "s6-setuidgid", "runsvdir", "runsv", "chpst", "svscan", "supervise", "monit", "systemd", "init",
	"su", "runuser", "setpriv", "doas", "start-stop-daemon", "sshd", "sshd-session", "login", "cron", "crond", "run-parts", "screen", "tmux", "script", "watch", "make", "xargs", "find")

// byHand tells whether there is nothing above p in its container but shells and programs that start others.
func byHand(p *Proc) bool {
	for q := p.Parent(); sameContainer(p, q); q = q.Parent() {
		if !shells[q.Image] && !wrappers[q.Image] && !starters[q.Image] && !managers[path.Base(q.File)] {
			return false
		}
	}
	return true
}

// routine tells whether medium alerts for a program mean little. The rules were written for whole
// machines: start scripts, administrators and installations do many of these things.
func routine(p *Proc) bool {
	return p.Installer || p.Origin == "" && byHand(p)
}

// routineStart is the same for the start of p. A service has itself as origin, so what counts is who started it.
func routineStart(p *Proc) bool {
	q := p.Parent()
	return routine(p) || p.Service && (!sameContainer(p, q) || q.Origin == "") && byHand(p)
}

// program is the path that the rules see. They look for "/sh" at the end, also when busybox was started as "/tmp/x".
func (p *Proc) program() string {
	if p.Link != "" && path.Base(p.Path) != p.Image {
		return path.Join(path.Dir(p.Path), p.Image)
	}
	return p.Path
}

// startedAs is the path that was used to start the program: "/tmp/x" for a link to /bin/sh. Rules about folders like /tmp look for this one.
func (p *Proc) startedAs() string {
	if p.Link != "" && p.File == p.Path { // otherwise it is the link to a script
		return p.Link
	}
	return p.program()
}

// match returns an alert for every rule of the category that fits the fields, with the real name of the program or the one that was used.
func (s *Sigma) match(category string, p *Proc, routine bool, fields map[string]string) []Alert {
	fields["Image"], fields["User"] = p.program(), strconv.Itoa(int(p.UID))
	if p.UID == 0 {
		fields["User"] = "root"
	}
	entries := []*sigmalite.LogEntry{{Fields: fields}}
	image, parent := p.startedAs(), fields["ParentImage"]
	if parent != "" {
		parent = p.ParentProcess().startedAs()
	}
	if image != fields["Image"] || parent != fields["ParentImage"] {
		used := maps.Clone(fields)
		if used["Image"] = image; parent != "" {
			used["ParentImage"] = parent
		}
		entries = append(entries, &sigmalite.LogEntry{Fields: used})
	}
	var out []Alert
	for _, r := range s.rules[category] {
		if slices.ContainsFunc(entries, func(e *sigmalite.LogEntry) bool { return r.Detection.Matches(e, nil) }) {
			level := string(r.Level)
			if shellBelow[r.ID] && shells[p.Image] {
				if level = "low"; strings.ContainsAny(shellCommand(p.Args), ";|&`$<>\n") { // more than one command
					level = "medium"
				}
			}
			if level == "medium" && routine {
				level = "low"
			}
			out = append(out, Alert{Rule: "sigma:" + r.ID, Severity: level, Reason: r.Title, Author: r.Author, URL: r.url, Attack: r.attack})
		}
	}
	return out
}

func (s *Sigma) CheckExec(p *Proc) []Alert {
	fields := map[string]string{"CommandLine": strings.Join(p.Args, " "), "ParentImage": "", "ParentCommandLine": ""}
	parent := ""
	if q := p.ParentProcess(); q != nil {
		fields["ParentImage"], fields["ParentCommandLine"], parent = q.program(), strings.Join(q.Args, " "), q.startedAs()
	}
	low := routineStart(p)
	key := maphash.String(s.seed, strings.Join([]string{strconv.FormatBool(low), p.program(), p.startedAs(), strconv.Itoa(int(p.UID)), fields["CommandLine"],
		fields["ParentImage"], parent, fields["ParentCommandLine"]}, "\x00"))
	alerts, known := s.starts[key]
	if !known {
		if len(s.starts) >= 10000 {
			clear(s.starts)
		}
		alerts = s.match("process_creation", p, low, fields)
		s.starts[key] = alerts
	}
	return alerts
}

func (s *Sigma) CheckFile(p *Proc, e Event) []Alert {
	return s.match("file_event", p, routine(p), map[string]string{"TargetFilename": e.Path})
}

func (s *Sigma) CheckConnect(p *Proc, e Event) []Alert {
	return s.match("network_connection", p, routine(p), map[string]string{
		"DestinationIp": e.Dest.Addr().String(), "DestinationPort": strconv.Itoa(int(e.Dest.Port())), "Initiated": "true"})
}

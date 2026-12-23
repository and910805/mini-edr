package main

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

type Alert struct {
	Rule     string
	Severity string
	Reason   string
	Attack   []string // MITRE ATT&CK techniques
	Author   string   // Sigma rules only; their licence requires it in the message
	URL      string
}

var (
	// Programs that answer requests from outside, or run the code of such a service.
	reService = newNameRule(`^(node|nodejs|bun|deno|java|jsvc|php|php-fpm|php-cgi|frankenphp|python|pypy|ruby|perl|dotnet|beam\.smp` +
		`|nginx|openresty|httpd|httpd\.worker|apache2|lighttpd|caddy|gunicorn|uwsgi` +
		`|postgres|mysqld|mariadbd|mongod|redis-server|valkey-server|memcached)[0-9.]*t?$`)
	shells = set("sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "csh", "tcsh", "bsd-csh", "fish")
	// System tools written in Ruby or Python. They are no services, and changing the system is their job.
	managers = set("omnibus-ctl", "gitlab-ctl", "chef-client", "cinc-client", "puppet", "ansible-playbook", "salt-minion", "salt-call",
		"cloud-init", "supervisord", "dpkg-reconfigure", "dpkg-preconfigure", "dnf", "yum", "unattended-upgrade", "unattended-upgrades", "adduser", "addgroup", "deluser", "delgroup",
		"pam-auth-update", "deb-systemd-helper", "deb-systemd-invoke", "update-rc.d", "add-apt-repository", "fail2ban-server", "fail2ban-client", "certbot")

	// Programs that start on their own, log people in, or are loaded by every program.
	reSensitive = regexp.MustCompile(`^/etc/(passwd|shadow|group|gshadow|sudoers|crontab|anacrontab|profile|environment|(bash[./])?bashrc|rc\.local|inittab|ld\.so\.(preload|conf|cache))$` +
		`|^/etc/(cron\.[a-z]+|crontabs|periodic|sudoers\.d|profile\.d|init\.d|systemd/system|ld\.so\.conf\.d|pam\.d|udev/rules\.d)/` +
		`|^/var/spool/cron/|/\.ssh/(authorized_keys2?|config|rc)$|/\.(bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile)$` +
		`|/\.config/(systemd/user|autostart)/`)
	// Settings that decide what is recorded, who may connect and where programs come from, and the lists of installed programs.
	reSettings = regexp.MustCompile(`^/etc/(audit|audisp|libaudit\.conf|rsyslog|syslog|logrotate|selinux|apparmor|security|systemd|ssh|sshd|hosts$|nsswitch\.conf$|resolv\.conf$|sysctl|modprobe|modules|apt|yum|dnf|pki|ssl/certs` +
		`|ca-certificates|iptables|nftables|ufw|firewalld|default|login\.defs|sssd|krb5|xdg/autostart)` +
		`|^/(usr/)?lib/(apk|sysimage/rpm)/|^/var/lib/(dpkg|rpm|apk)/`)
	// Regular files do not belong in /dev.
	reDevice = regexp.MustCompile(`^/dev/`)
	reShared = regexp.MustCompile(`^/dev/(shm|mqueue|hugepages|pts)/`)
	reSystem = regexp.MustCompile(`^/(usr/(local/)?)?s?bin/|^/(usr/)?lib(64)?/`)
	// .htaccess and .user.ini can make a web server run other files as programs.
	reCode = regexp.MustCompile(`(?i)\.(js|mjs|cjs|php[3-8]?|pht|phtml|phar|jsp|jspx|jspf|war|asp|aspx|ashx|asmx|cshtml|pyc?|rb|pl|cgi|sh|so(\.[0-9.]+)?)$` +
		`|/\.(htaccess|user\.ini)$|/(site|dist)-packages/[^/]+\.pth$`) // Python runs lines of .pth there; others are often models
	// The ones that a web server runs for whoever asks for their address.
	rePage = regexp.MustCompile(`(?i)\.(php[3-8]?|pht|phtml|phar|jsp|jspx|jspf|war|asp|aspx|ashx|asmx|cshtml|cgi|pl)$|/\.(htaccess|user\.ini)$`)
	reTemp = regexp.MustCompile(`^(/tmp|/var/tmp|/dev/shm)/`)
	// Where PHP keeps an uploaded file until the page moves it. The name is longer since PHP 8.4.
	reUpload = regexp.MustCompile(`/php([0-9a-v]{13})?[A-Za-z0-9]{6}$`)
	// Files that make the kernel run a program outside the container.
	reEscape     = regexp.MustCompile(`/kernel/(core_pattern|modprobe|hotplug)$|/sys/kernel/uevent_helper$|/release_agent$|/binfmt_misc/register$`)
	reSysrq      = regexp.MustCompile(`/proc/sysrq-trigger$`)
	rePyCache    = regexp.MustCompile(`/__pycache__/[^/]+\.pyc(\.\d+)?$`)
	reLibrary    = regexp.MustCompile(`\.so(\.[0-9.]+)?$`)                                            // links to these are usual
	reDescriptor = regexp.MustCompile(`^(/proc/(self|thread-self|\d+)/(task/\d+/)?fd/|/dev/fd/)\d+$`) // a file without a name
	reProcMem    = regexp.MustCompile(`(^|/)proc/\d+/(task/\d+/)?mem$`)

	// Programs that read and write the account files as their job.
	accounts = set("su", "sudo", "login", "sshd", "sshd-session", "passwd", "chpasswd", "unix_chkpwd", "unix_update", "useradd", "usermod", "userdel",
		"groupadd", "groupmod", "groupdel", "adduser", "addgroup", "gpasswd", "chage", "chsh", "chfn", "newgrp", "newusers", "runuser",
		"pwck", "grpck", "pwconv", "grpconv", "vipw", "vigr")
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// firstWord returns the position of the first argument that is not an option, or 0.
func firstWord(args []string) int {
	for i := 1; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			return i
		}
	}
	return 0
}

// memo remembers the answers of a function about names, because the same few programs start all the time.
type memo[T any] struct {
	ask   func(string) T
	lock  sync.Mutex
	known map[string]T
}

func remember[T any](ask func(string) T) *memo[T] { return &memo[T]{ask: ask, known: map[string]T{}} }

func (m *memo[T]) of(name string) T {
	m.lock.Lock()
	defer m.lock.Unlock()
	answer, ok := m.known[name]
	if !ok {
		if len(m.known) >= 1000 {
			clear(m.known)
		}
		answer = m.ask(name)
		m.known[name] = answer
	}
	return answer
}

// nameRule is a regular expression for names, with a memory.
type nameRule struct {
	*regexp.Regexp
	*memo[bool]
}

func newNameRule(expression string) nameRule {
	re := regexp.MustCompile(expression)
	return nameRule{re, remember(re.MatchString)}
}

func (r nameRule) MatchString(name string) bool { return r.of(name) }

func isService(p *Proc, more map[string]bool) bool {
	if more[p.Image] {
		return true
	}
	return reService.MatchString(p.Image) && !(p.command.harmless(p) && !p.command.module &&
		(managers[path.Base(p.command.script)] || p.command.script == "/usr/share/debconf/frontend"))
}

// --- package managers -------------------------------------------------------------------

var (
	installers   = set("npm", "npx", "yarn", "yarnpkg", "pnpm", "pnpx", "bun", "deno", "pip", "uv", "poetry", "gem", "bundle", "bundler", "composer")
	installWords = set("install", "i", "ci", "clean-install", "add", "update", "upgrade", "up", "rebuild", "remove", "uninstall", "sync", "link",
		"dedupe", "create", "init", "dlx", "wheel", "download", "cache", "require")
	// These also run scripts and files, and take any other word for the name of one.
	runtimeWords = map[string]map[string]bool{
		"bun":  set("install", "i", "ci", "add", "a", "update", "remove", "rm", "uninstall", "link", "unlink", "create", "c", "init", "pm"),
		"deno": set("install", "i", "add", "remove", "uninstall", "cache", "init", "upgrade", "update", "outdated"),
	}
	// These run the scripts in package.json with a shell. Others run a program in their own process, as in "bundle exec puma".
	runners  = set("npm", "npx", "yarn", "yarnpkg", "pnpm", "pnpx", "bun", "deno")
	runWords = set("run", "run-script", "start", "stop", "restart", "test", "exec", "x")
	reAsks   = regexp.MustCompile(`^(--version|-v|-V|--help|-h)$`)
)

// Options whose value is the next word, as in "npm --prefix client install".
var reInstallerValue = regexp.MustCompile(`^(--(prefix|cwd|dir|directory|project|filter|workspace|loglevel|registry|cache|cache-dir|userconfig|gemfile|python)|-C|-F)$`)

var reVersion = regexp.MustCompile(`(-cli)?(-?[0-9][0-9.]*)?(\.([cm]?js|phar))?$`)

// installerName turns "/usr/bin/pip3.13" into "pip", and "npm-cli.js" into "npm".
func installerName(s string) string { return withoutVersion.of(path.Base(s)) }

var withoutVersion = remember(func(name string) string { return reVersion.ReplaceAllString(name, "") })

func isManager(name string) bool { return installers[installerName(name)] }

// isInstaller recognises package managers. Writing programs is their job, so that alone is not suspicious.
// An attacker chooses the arguments, so they only count if the package manager is what runs: not for a shell,
// and not for "python3 -c 'code' npm install".
func isInstaller(p *Proc) (name string, self, children bool) {
	if len(p.loader) > 0 { // which can load other code with it, and nobody starts a package manager like that
		return "", false, false
	}
	name, rest := installerName(p.Image), p.Args[min(1, len(p.Args)):]
	if reService.MatchString(p.Image) { // "node /usr/bin/npm install", "python -m pip install" or "bun install"
		c := p.command
		if !c.harmless(p) {
			return "", false, false
		}
		if script := path.Base(c.script); c.module && (script == "venv" || script == "ensurepip") {
			return script, true, true
		} else if isManager(script) {
			name, rest = installerName(script), c.rest
		}
	}
	if !installers[name] {
		return "", false, false
	}
	if name == "npx" || name == "pnpx" { // installs a program, then runs it
		return name, true, false
	}
	for i, a := range rest {
		if i > 0 && (reInstallerValue.MatchString(rest[i-1]) || name == "composer" && rest[i-1] == "-d" || name == "npm" && rest[i-1] == "-w") {
			continue
		}
		if !strings.HasPrefix(a, "-") && !(name == "uv" && a == "pip") {
			words := runtimeWords[name]
			if words == nil {
				words = installWords
			}
			return name, words[a], words[a]
		}
	}
	yarn := (name == "yarn" || name == "yarnpkg") && !slices.ContainsFunc(rest, reAsks.MatchString)
	return name, yarn, yarn
}

// Package managers of the system. EDR-022 reports that a service uses them.
var (
	packageTools = set("apt", "apt-get", "aptitude", "dpkg", "yum", "dnf", "dnf-3", "dnf5", "microdnf", "rpm", "apk", "zypper", "pacman", "snap", "opkg", "tdnf")
	packageWords = set("install", "add", "update", "upgrade", "dist-upgrade", "full-upgrade", "remove", "purge", "del", "erase", "localinstall", "reinstall", "in", "rm", "-i", "-U", "-Uvh", "-ivh", "-e",
		"--install", "--upgrade", "--erase", "--remove", "--purge", "--unpack", "--configure", "-r", "-P", "-S", "-Sy", "-Syu", "-R")
)

// changesPackages tells whether a package manager of the system was told to install or remove something.
func changesPackages(name string, args []string) bool {
	args = args[min(1, len(args)):]
	first := firstWord(append([]string{""}, args...))
	switch { // questions with options that mean something else for other programs
	case name == "apk" && first > 0 && slices.Contains([]string{"info", "list", "search"}, args[first-1]),
		name == "dpkg" && has(args, "-S"),
		name == "rpm" && slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-q") || a == "--query" }):
		return false
	}
	return slices.ContainsFunc(args, func(a string) bool { return packageWords[a] })
}

// installsPackages tells whether p is a package manager of the system that installs something, or part of that.
func installsPackages(p *Proc) bool {
	for q, i := p, 0; i < 10 && (q == p || sameContainer(p, q)) && q.Origin != ""; q, i = q.Parent(), i+1 {
		if name := path.Base(q.File); packageTools[name] && reSystem.MatchString(q.File) && changesPackages(name, q.Args) {
			return true
		}
	}
	return false
}

// --- programs ---------------------------------------------------------------------------

// Programs that only start another one, or are used for that.
var wrappers = set("env", "timeout", "nice", "ionice", "nohup", "setsid", "stdbuf", "sudo", "gosu", "su-exec", "tini", "dumb-init",
	"time", "flock", "watch", "xargs", "find", "awk", "gawk", "mawk", "script", "taskset", "chrt", "start-stop-daemon", "run-parts", "chroot", "unshare", "setpriv", "setarch")

// starter returns the program that p was started by. Wrappers are passed over, and helpers
// that replace themselves with p, like jspawnhelper in Java 17.
func starter(p *Proc) *Proc {
	q := p.Parent()
	for q != nil && (q.PID == p.PID || wrappers[q.Image]) && !shells[q.Image] && !q.Service {
		q = q.Parent()
	}
	if !sameContainer(p, q) {
		return nil
	}
	return q
}

// shellCommand returns the text given to "sh -c".
func shellCommand(args []string) string {
	found := false
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case found && a == "--" && i+1 < len(args): // system() and popen() since glibc 2.38
			return args[i+1]
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
			if found = found || strings.Contains(a, "c"); found && strings.HasSuffix(a, "o") && len(a) == 2 { // "-c -o pipefail command"
				i++
			}
		case found && !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+"):
			return a
		}
	}
	return ""
}

// substitutes tells whether a shell command contains $(...) or `...`, but not only $((1+2)).
func substitutes(cmd string) bool {
	return strings.Contains(strings.ReplaceAll(cmd, "$((", ""), "$(") || strings.Contains(cmd, "`")
}

var (
	discovery     = set("whoami", "ifconfig", "netstat", "ss", "arp")
	weakDiscovery = set("uname", "hostname", "lscpu", "ip") // scripts use these to find out where they run
	reIDOption    = regexp.MustCompile(`^(-[a-zA-Z]*[ugG][a-zA-Z]*|--(user|group|groups))$`)
)

// checkDiscovery looks for the first commands of someone who does not know the system.
func checkDiscovery(p, parent *Proc) []Alert {
	strong := discovery[p.Image]
	weak := weakDiscovery[p.Image]
	if p.Image == "id" { // plain "id" is for people; scripts ask for one value
		weak = slices.ContainsFunc(p.Args, reIDOption.MatchString)
		strong = !weak
	}
	switch {
	case p.Via != "" && strong:
		return []Alert{{Rule: "EDR-003", Severity: "high", Reason: p.Via + " ran the discovery command " + p.Image + " through a shell"}}
	case p.Via != "" && weak:
		return []Alert{{Rule: "EDR-003", Severity: "low", Reason: p.Via + " ran " + p.Image + " through a shell"}}
	case parent != nil && parent.Service && (p.Image == "whoami" || p.Image == "id" && strong):
		return []Alert{{Rule: "EDR-003", Severity: "medium", Reason: parent.Image + " ran the discovery command " + p.Image}}
	}
	return nil
}

// Options that make a program run other code. They are the target of argument
// injection: the attacker controls an argument, not the command.
var (
	reJavaCode   = regexp.MustCompile(`^-(javaagent|agentpath|agentlib):|^-XX:On(OutOfMemory)?Error=`)
	reGitConfig  = regexp.MustCompile(`(?i)^(core\.(sshcommand|fsmonitor|hookspath|gitproxy|pager|editor|askpass)|diff\.external|protocol\.ext\.allow|(credential\.(\S+\.)?helper|alias\.[^=]+)=!)`)
	reGitDefault = regexp.MustCompile(`(?i)^core\.(fsmonitor=(false|true|0)?|hookspath=(/dev/null)?|(pager|editor)=(cat|less|true|:)?|sshcommand=ssh( [\w@%+=:,./ -]*)?)$`)
	rePager      = regexp.MustCompile(`^(\S*/)?(cat|less|more|true|vi|vim|)$`)
	reGitShortU  = regexp.MustCompile(`^-[qvnls]*u(.*)$`)
	reSSHOption  = regexp.MustCompile(`(?i)(proxy|local|knownhosts)command`)
	reGitPack    = regexp.MustCompile(`^(\S*/)?git[ -](upload|receive)-pack$`)
	reCompressor = regexp.MustCompile(`^(\S*/)?(un)?(gzip|pigz|bzip2|pbzip2|lbzip2|xz|pixz|zstd|zstdmt|lz4|lzip|lzma|lzop|brotli|compress)( -\S+)*$`)
	reSSHCommand = regexp.MustCompile(`(?i)^\s*(proxycommand|localcommand|knownhostscommand)[\s=]+(\S.*)$`)
)

// option compares args[i] with the names of long options, which may be shortened, and returns the value.
func option(args []string, i int, names ...string) (string, bool) {
	name, value, joined := strings.Cut(args[i], "=")
	for _, n := range names {
		if name == n || len(name) > 2 && strings.HasPrefix(name, "--") && strings.HasPrefix(n, name) {
			if !joined && i+1 < len(args) {
				value = args[i+1]
			}
			return value, true
		}
	}
	return "", false
}

// codeOption returns the first option of p that runs other code, with its value.
func codeOption(p *Proc) string {
	args := p.Args
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch p.Image {
		case "java":
			if reJavaCode.MatchString(a) {
				return a
			}
		case "git":
			names := []string{"--upload-pack", "--receive-pack", "--exec"}
			if slices.Contains(args[1:i], "clone") {
				if m := reGitShortU.FindStringSubmatch(a); m != nil { // -u value, -uvalue, -quvalue
					if m[1] == "" && i+1 < len(args) {
						m[1] = args[i+1]
					}
					if m[1] != "" && !reGitPack.MatchString(m[1]) {
						return a + " (" + m[1] + ")"
					}
				}
			}
			if slices.Contains(args[1:i], "grep") {
				pager, _ := strings.CutPrefix(a, "-O")
				if v, ok := option(args[:i+1], i, "--open-files-in-pager"); ok {
					pager = v
				}
				if pager != a && !rePager.MatchString(pager) {
					return a
				}
			}
			if v, ok := option(args, i, names...); ok && v != "" && !reGitPack.MatchString(v) {
				return a + " (" + v + ")"
			}
			setting := strings.TrimPrefix(strings.TrimPrefix(a, "--config="), "-c")
			if !strings.Contains(setting, "=") && !strings.HasPrefix(a, "ext::") { // "git config name" only asks, "git config name value" sets
				if i+1 == len(args) || !slices.Contains(args[1:i], "config") {
					continue
				}
				setting += "=" + args[i+1]
			}
			if strings.HasPrefix(a, "ext::") || reGitConfig.MatchString(setting) && (!reGitDefault.MatchString(setting) || reSSHOption.MatchString(setting)) {
				return a
			}
		case "tar", "bsdtar":
			v, ok := option(args, i, "--checkpoint-action")
			if ok && strings.HasPrefix(v, "exec=") {
				return a + " (" + v + ")"
			}
			if v, ok = option(args, i, "--to-command", "--info-script", "--new-volume-script", "-F"); ok && v != "" {
				return a + " (" + v + ")"
			}
			if v, ok = option(args, i, "--use-compress-program", "-I"); !ok && strings.HasPrefix(a, "-I") {
				v, ok = a[2:], true
			}
			if ok && v != "" && !reCompressor.MatchString(v) {
				return a + " (" + v + ")"
			}
		case "ssh", "scp", "sftp":
			if p.Image != "ssh" && strings.HasPrefix(a, "-S") { // the program to use instead of ssh
				return a
			}
			v, ok := strings.CutPrefix(a, "-o")
			if ok && v == "" && i+1 < len(args) {
				v = args[i+1]
			}
			if m := reSSHCommand.FindStringSubmatch(v); ok && m != nil && !strings.EqualFold(m[2], "none") {
				return "-o " + v
			}
		}
	}
	return ""
}

func shorten(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

func checkExec(p *Proc) []Alert {
	var out []Alert
	parent := starter(p)

	if shells[p.Image] && parent != nil && parent.Service {
		// Only a hint: normal programs do this too, for example "sh -c 'which npm'".
		out = append(out, Alert{Rule: "EDR-001", Severity: "low", Reason: parent.Image + " started a shell"})
		if substitutes(shellCommand(p.Args)) {
			out = append(out, Alert{Rule: "EDR-002", Severity: "medium", Reason: parent.Image + " started a shell whose command line contains a command substitution"})
		}
	}
	out = append(out, checkDiscovery(p, parent)...)
	if parent != nil && parent.Origin != "" && !p.Installer {
		if o := codeOption(p); o != "" {
			severity := "high"
			if p.Image == "java" { // monitoring agents are loaded this way too
				severity = "medium"
			}
			out = append(out, Alert{Rule: "EDR-013", Severity: severity, Reason: parent.Origin + " started " + p.Image + " with an option that runs other code: " + shorten(o, 200)})
		}
	}
	if p.Origin != "" {
		found := slices.Concat(checkShell(p, parent), checkTool(p), checkAdmin(p), checkSearch(p))
		if p.Installer { // installations use many of these programs, but have no use for a miner or a shell for a person
			found = slices.DeleteFunc(found, func(a Alert) bool { return a.Severity != "high" })
		}
		out = append(out, found...)
	}
	runs := p.Installer || slices.ContainsFunc(p.Args, func(a string) bool { return runWords[a] })
	if runs && p.manager != "" && parent != nil && parent.Origin != "" && !parent.Installer && !parent.script {
		// Much of what follows is not reported, so this is.
		out = append(out, Alert{Rule: "EDR-022", Severity: "low", Reason: parent.Origin + " started a package manager (" + p.manager + ")", Attack: []string{"T1105"}})
	}
	if p.Origin != "" && (p.File != p.Path && reDescriptor.MatchString(p.File) || reDescriptor.MatchString(p.command.script) || len(p.loader) > 0 && reDescriptor.MatchString(p.Path)) {
		out = append(out, Alert{Rule: "EDR-015", Severity: "medium", Reason: p.Origin + " started a script or program through an open file; it may exist only in memory"})
	}
	if p.unclear && p.Origin != "" {
		out = append(out, Alert{Rule: "EDR-015", Severity: "medium", Reason: p.Origin + " started a program in a way that hides which one it is (" + p.Image + ")", Attack: []string{"T1036"}})
	} else if p.command.hidden && p.byService && !p.Installer {
		out = append(out, Alert{Rule: "EDR-015", Severity: "medium", Reason: p.Origin + " started a script in a way that hides which one it is, with " + p.Image, Attack: []string{"T1036"}})
	} else if len(p.loader) > 0 && p.Origin != "" && !reDescriptor.MatchString(p.Path) {
		// Rarely needed. It starts files that may not be run, and the name of the process is that of the loader.
		out = append(out, Alert{Rule: "EDR-015", Severity: "low", Reason: p.Origin + " started " + p.Image + " through the dynamic loader", Attack: []string{"T1036"}})
	}
	if p.Unlinked && p.Origin != "" {
		out = append(out, Alert{Rule: "EDR-015", Severity: "high", Reason: p.Origin + " started a program that has no file on disk"})
	}
	return out
}

type (
	optionWithValue struct{ program, option *regexp.Regexp }
	optionsOf       struct{ program, options *regexp.Regexp }
)

// The options of shells and interpreters whose value is the next word.
var valueOptions = []optionWithValue{
	{regexp.MustCompile(`sh(93)?$`), regexp.MustCompile(`^([-+][a-zA-Z]*[oO]|--rcfile|--init-file)$`)},
	{regexp.MustCompile(`^(python|pypy)`), regexp.MustCompile(`^-[a-zA-Z]*[WX]$|^--check-hash-based-pycs$`)},
	{regexp.MustCompile(`^php`), regexp.MustCompile(`^-[dcz]$`)},
	{regexp.MustCompile(`^(perl|ruby)`), regexp.MustCompile(`^-I$`)},
	{regexp.MustCompile(`^node`), regexp.MustCompile(`^(-[rCc]|--(require|import|loader|experimental-loader|conditions|title|env-file|input-type))$`)},
	{regexp.MustCompile(`^(bun|deno)$`), regexp.MustCompile(`^--cwd$`)},
}

// The first option in a word that takes the rest of it, or the next word: code or a module.
var rePythonOption = regexp.MustCompile(`^-[bBdEhiIOPqRsSuvVx?]*([cm])(.*)$`)

// Options that cannot make an interpreter run other code, each word followed by a zero byte. See harmless.
var harmlessOptions = []optionsOf{
	{regexp.MustCompile(`^(python|pypy)`), regexp.MustCompile(`^(-[bBdEIOPqRsSuvx]+\x00|-W\x00?\w+(:[^:\x00]*(:\w*)?)?\x00|-X\x00?(dev|utf8(=[01])?|importtime|faulthandler|(frozen_modules|no_debug_ranges|int_max_str_digits|gil|warn_default_encoding)(=\w+)?)\x00)*(-[bBdEIOPqRsSuvx]*m[^\x00]*\x00)?$`)},
	{regexp.MustCompile(`^perl`), regexp.MustCompile(`^(-[wWTtU]+\x00)*$`)},
	{regexp.MustCompile(`^ruby`), regexp.MustCompile(`^(-(w|W\d?|W:[\w-]+|U|S)\x00|--(disable|enable)[=-][\w,-]+\x00|--[yz]?jit\x00)*$`)},
	{regexp.MustCompile(`^php`), regexp.MustCompile(`^(-[nq]+\x00|-d\x00?(memory_limit|allow_url_fopen|phar\.readonly|max_execution_time|error_reporting|display_errors|date\.timezone|detect_unicode|default_socket_timeout|xdebug\.mode|opcache\.enable(_cli)?)(=[^\x00\n]*)?\x00)*$`)},
	{regexp.MustCompile(`^node`), regexp.MustCompile(`^(--(no-)?(warnings|deprecation|enable-source-maps|expose[-_]gc|trace-(warnings|deprecation|uncaught|exit)|preserve-symlinks(-main)?|openssl-legacy-provider|pending-deprecation|throw-deprecation|abort-on-uncaught-exception|use-(bundled|openssl|system)-ca|jitless|permission|node-snapshot|addons|network-family-autoselection|optimize-for-size|insecure-http-parser|tls-(min|max)-v1\.[0-3]|experimental-(vm-modules|json-modules|require-module|strip-types|fetch|wasm-modules|global-navigator|global-webcrypto|websocket|repl-await|detect-module|sqlite|webstorage))\x00` +
		`|--(max[-_]old[-_]space[-_]size|max[-_]semi[-_]space[-_]size|stack[-_]size|max-http-header-size|dns-result-order|unhandled-rejections|disable-warning|stack-trace-limit|disable-proto)=[^\x00]*\x00)*$`)},
	{regexp.MustCompile(`^(bun|deno)$`), regexp.MustCompile(`^(--(silent|quiet|verbose|cwd=[^\x00]*)\x00|-q\x00|--cwd\x00[^\x00]*\x00)*$`)},
}

func isPython(p *Proc) bool {
	return strings.HasPrefix(p.Image, "python") || strings.HasPrefix(p.Image, "pypy")
}

// --- files ------------------------------------------------------------------------------

// actor describes who did something: "node", or "sh, started by node,".
func actor(p *Proc) string {
	if p.Origin == "" || p.Image == p.Origin {
		return p.Image
	}
	return p.Image + ", started by " + p.Origin + ","
}

func isAccountTool(p *Proc) bool {
	return accounts[p.Image] && p.ofSystem()
}

func checkFile(p *Proc, e Event) []Alert {
	if p.Container != "" && reEscape.MatchString(e.Path) {
		return []Alert{{Rule: "EDR-016", Severity: "high", Reason: actor(p) + " opened a kernel setting for writing that runs programs on the host"}}
	}
	if p.Container != "" && reSysrq.MatchString(e.Path) {
		return []Alert{{Rule: "EDR-016", Severity: "high", Reason: actor(p) + " opened a kernel setting for writing that can stop the host", Attack: []string{"T1529"}}}
	}
	if p.Origin == "" {
		return nil
	}
	if a := checkEmptied(p, e); a != nil {
		return a
	}
	switch {
	case reSensitive.MatchString(e.Path): // package managers too: malicious packages do this
		return []Alert{{Rule: "EDR-004", Severity: "high", Reason: actor(p) + " wrote to a system or login file"}}
	case reProcMem.MatchString(e.Path):
		return []Alert{{Rule: "EDR-016", Severity: "medium", Reason: actor(p) + " opened the memory of a process for writing"}}
	case p.Installer:
		return nil
	case (reSystem.MatchString(e.Path) || reSettings.MatchString(e.Path)) && installsPackages(p): // one alert of EDR-022, not one for each file
		return nil
	case isPython(p) && rePyCache.MatchString(e.Path): // Python keeps compiled modules next to the source
		return nil
	case reSystem.MatchString(e.Path):
		return []Alert{{Rule: "EDR-004", Severity: "high", Reason: actor(p) + " wrote to a system or login file"}}
	case reSettings.MatchString(e.Path):
		return []Alert{{Rule: "EDR-004", Severity: "medium", Reason: actor(p) + " wrote to a setting of the system"}}
	case reDevice.MatchString(e.Path) && !reShared.MatchString(e.Path):
		return []Alert{{Rule: "EDR-004", Severity: "medium", Reason: actor(p) + " wrote a regular file in /dev"}}
	case reCode.MatchString(e.Path):
		if rePyCache.MatchString(e.Path) || strings.Contains(e.Path, "/.cache/") && !rePage.MatchString(e.Path) { // generated by the program itself
			return []Alert{{Rule: "EDR-005", Severity: "low", Reason: actor(p) + " wrote a program file to a cache"}}
		}
		return []Alert{{Rule: "EDR-005", Severity: "medium", Reason: actor(p) + " wrote a program file"}}
	case e.Created && reTemp.MatchString(e.Path):
		return []Alert{{Rule: "EDR-007", Severity: "low", Reason: actor(p) + " created a file in a temporary folder"}}
	case strings.HasPrefix(e.Path, "/etc/"):
		if e.Created || e.Type == evRename && !strings.HasPrefix(e.From, "/etc/") {
			return []Alert{{Rule: "EDR-004", Severity: "medium", Reason: actor(p) + " created a file in /etc"}}
		}
		return []Alert{{Rule: "EDR-004", Severity: "low", Reason: actor(p) + " wrote a file in /etc"}}
	}
	return nil
}

// --- traces -----------------------------------------------------------------------------

// logNames are the names of command histories and logs. The kernel side reports deleting these only.
var logNames = append([]string{"auth.log", "secure", "messages", "syslog", "kern.log", "daemon.log", "user.log", "cron", "cron.log", "maillog", "mail.log",
	"wtmp", "btmp", "utmp", "lastlog", "faillog", "audit.log", "boot.log", "dpkg.log", "access.log", "error.log", "access_log", "error_log"}, historyNames...)

var historyNames = []string{".bash_history", ".sh_history", ".ash_history", ".zsh_history", ".history", ".python_history", ".mysql_history", ".psql_history"}

var (
	reHistory   = regexp.MustCompile(`/\.((ba|a|z)?sh|python|mysql|psql)?_?history$`)
	reSystemLog = regexp.MustCompile(`^/var/log/(.*/)?(auth\.log|secure|messages|syslog|(kern|daemon|user|cron|mail|boot|dpkg|audit)\.log|cron|maillog|wtmp|btmp|lastlog|faillog)$|^(/var)?/run/utmp$|^/var/log/(journal|audit)/`)
	reAccessLog = regexp.MustCompile(`^/var/log/.*(access|error)[._]log$`)
)

// checkTraces looks for logs and command histories that a service deletes, renames or empties.
func checkTraces(p *Proc, file, did string) []Alert {
	switch {
	case p.Origin == "":
	case reHistory.MatchString(file):
		// A shell for a person shortens its own history, and Python writes its own again.
		if shells[p.Image] && shellCommand(p.Args) == "" || isPython(p) && path.Base(file) == ".python_history" {
			return nil
		}
		return []Alert{{Rule: "EDR-017", Severity: "high", Reason: actor(p) + " " + did + " a command history", Attack: []string{"T1070.003"}}}
	case reSystemLog.MatchString(file):
		return []Alert{{Rule: "EDR-017", Severity: "high", Reason: actor(p) + " " + did + " a log of the system", Attack: []string{"T1685.006"}}}
	case reAccessLog.MatchString(file) && !p.Service: // a service may handle its own
		return []Alert{{Rule: "EDR-017", Severity: "medium", Reason: actor(p) + " " + did + " a log", Attack: []string{"T1685.006"}}}
	}
	return nil
}

func checkEmptied(p *Proc, e Event) []Alert {
	if !e.Emptied {
		return nil
	}
	return checkTraces(p, e.Path, "emptied")
}

// --- more rights ------------------------------------------------------------------------

func checkMode(p *Proc, e Event) []Alert {
	if p.Origin == "" || p.Installer {
		return nil
	}
	return []Alert{{Rule: "EDR-018", Severity: "high", Reason: actor(p) + " made a program run with the rights of its owner or group (setuid)"}}
}

// Programs that look into others as their job. They are also what an intruder would use.
var debuggers = set("gdb", "gcore", "lldb", "strace", "ltrace", "perf", "createdump", "chrome_crashpad_handler", "crashpad_handler", "py-spy", "rbspy", "phpspy", "jmap", "jstack", "jhsdb", "rr", "delve", "dlv")

func checkTrace(p, other *Proc) []Alert {
	if p.Origin == "" {
		return nil
	}
	name, severity := "another process", "high"
	if other != nil {
		name = other.Image
	}
	if debuggers[p.Image] {
		severity = "medium"
	}
	return []Alert{{Rule: "EDR-019", Severity: severity, Reason: actor(p) + " opened the memory of " + name}}
}

// Programs that need raw sockets as their job.
var probes = set("ping", "ping6", "fping", "arping", "traceroute", "tracepath", "mtr", "mtr-packet", "dhclient", "dhcpcd", "udhcpc")

func checkSocket(p *Proc, e Event) []Alert {
	if p.Origin == "" || probes[p.Image] || e.Family != 17 && (e.Proto == 1 || e.Proto == 58) { // ICMP
		return nil
	}
	return []Alert{{Rule: "EDR-020", Severity: "medium", Reason: actor(p) + " opened a socket that sees whole network packets"}}
}

// checkRename treats the new name like a file that was written there.
func checkRename(p *Proc, e Event) []Alert {
	if p.Origin != "" && reUpload.MatchString(e.From) && reCode.MatchString(e.Path) {
		return []Alert{{Rule: "EDR-010", Severity: "high", Reason: p.Origin + " stored an uploaded file under a name that can be run"}}
	}
	// A second name for a file with credentials would hide a later read.
	out := slices.Concat(checkFile(p, e), checkRead(p, e.From), checkTraces(p, e.From, "renamed"))
	if p.Origin != "" && !p.Installer && reSystem.MatchString(e.From) && !reSystem.MatchString(e.Path) && saysMuch(path.Base(e.From)) {
		out = append(out, Alert{Rule: "EDR-006", Severity: "medium", Reason: actor(p) + " gave a program of the system another name: " + e.From, Attack: []string{"T1036.003"}})
	}
	return out
}

// secretNames are the names of files with credentials. The kernel side reports
// reads of these names only, up to 31 characters; checkRead then looks at the whole path.
var secretNames = append([]string{"shadow", "gshadow", "shadow-", "gshadow-", "environ", "kcore", "token", "credentials", "application_default_credentials.json",
	".git-credentials", ".netrc", ".pgpass", ".my.cnf", ".npmrc", ".pypirc", ".vault-token", ".dockercfg", ".htpasswd", ".env", "wp-config.php",
	"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "known_hosts", "authorized_keys"}, historyNames...)

var (
	reShadow  = regexp.MustCompile(`^/etc/g?shadow-?$`)
	rePsEnv   = regexp.MustCompile(`^[a-zA-Z]*e[a-zA-Z]*$`) // "ps e" prints the environment; other forms open the file as well
	reEnviron = regexp.MustCompile(`(^|/)proc/\d+/(task/\d+/)?environ$`)
	reSecret  = regexp.MustCompile(`^(/var)?/run/secrets/.*/token$|/\.aws/credentials$|/gcloud/application_default_credentials\.json$` +
		`|/\.(git-credentials|netrc|pgpass|my\.cnf|npmrc|pypirc|vault-token|dockercfg|htpasswd)$|/\.ssh/id_[a-z0-9]+$`)
	// Services read these themselves. Something they started has less reason to.
	reConfig = regexp.MustCompile(`/\.env$|/wp-config\.php$`)
	// Programs that read their own credentials, as "program path".
	reOwnSecret = regexp.MustCompile(`^(ssh|ssh-add|ssh-keygen|ssh-copy-id|sshd|sshd-session|sshd-auth|scp|sftp|dropbear) .*/(id_\w+|known_hosts|authorized_keys)$|^git\S* .*/\.(git-credentials|netrc)$|^(curl|wget) .*/\.netrc$` +
		`|^(psql|pg_\w+) .*/\.pgpass$|^(mysql|mariadb)\S* .*/\.my\.cnf$|^\w*sh .*/\.\w*history$|^docker\S* .*/\.env$` +
		`|^(python|pypy)\S* .*/\.python_history$|^(nginx|openresty|httpd|apache2|lighttpd|caddy) .*/\.htpasswd$`)
)

func checkRead(p *Proc, file string) []Alert {
	if p.Origin == "" || isAccountTool(p) || p.Image == "ps" && p.ofSystem() && !slices.ContainsFunc(p.Args[min(1, len(p.Args)):], rePsEnv.MatchString) || reOwnSecret.MatchString(p.Image+" "+file) {
		return nil
	}
	switch {
	case reShadow.MatchString(file):
		return []Alert{{Rule: "EDR-012", Severity: "high", Reason: actor(p) + " read the password file"}}
	case reEnviron.MatchString(file): // programs built with a sanitizer read their own
		return []Alert{{Rule: "EDR-012", Severity: "medium", Reason: actor(p) + " read the environment of a process"}}
	case file == "/proc/kcore":
		return []Alert{{Rule: "EDR-012", Severity: "high", Reason: actor(p) + " read the memory of the kernel"}}
	case reHistory.MatchString(file), reConfig.MatchString(file) && !p.Service && !shells[p.Image]:
		return []Alert{{Rule: "EDR-012", Severity: "medium", Reason: actor(p) + " read a file with credentials"}}
	case strings.HasSuffix(file, "/.ssh/known_hosts"), strings.HasSuffix(file, "/.ssh/authorized_keys"):
		return []Alert{{Rule: "EDR-012", Severity: "medium", Reason: actor(p) + " read which machines or people ssh knows", Attack: []string{"T1552.004", "T1018"}}}
	case reSecret.MatchString(file):
		if name := path.Base(file); (name == ".npmrc" || name == ".pypirc") && (p.Installer || p.manager != "") {
			return nil
		}
		return []Alert{{Rule: "EDR-012", Severity: "medium", Reason: actor(p) + " read a file with credentials"}}
	}
	return nil
}

// Files and folders that a link of a service should not lead to. Programs that unpack an archive
// or install a package follow such links when they write or read the next file.
var reLinked = regexp.MustCompile(`^/$|^/(etc|root|proc|sys|home|var/run|run)(/[^/]*)?$|/docker\.sock$|^/proc/[^/]+/(root|environ|mem|cwd)(/|$)`)

func checkLink(p *Proc, e Event) []Alert {
	if p.Origin == "" {
		return nil
	}
	installs := p.Installer || installsPackages(p)
	switch { // the place of the link counts like that of a file
	case reSensitive.MatchString(e.Path), !installs && reSystem.MatchString(e.Path):
		return []Alert{{Rule: "EDR-004", Severity: "high", Reason: actor(p) + " put a link in place of a system or login file"}}
	case !installs && reSettings.MatchString(e.Path):
		return []Alert{{Rule: "EDR-004", Severity: "medium", Reason: actor(p) + " put a link in place of a setting of the system"}}
	case !installs && reCode.MatchString(e.Path) && !reLibrary.MatchString(e.Path):
		return []Alert{{Rule: "EDR-005", Severity: "medium", Reason: actor(p) + " created a link with the name of a program file"}}
	case e.From == "":
		return []Alert{{Rule: "EDR-029", Severity: "medium", Reason: actor(p) + " created a link to a name that is too long to show"}}
	case strings.HasPrefix(e.Path, "/etc/") && strings.HasPrefix(e.From, "/etc/"):
		return nil
	}
	if !reLinked.MatchString(e.From) && !reSensitive.MatchString(e.From) && !reSecret.MatchString(e.From) && !reShadow.MatchString(e.From) {
		return nil
	}
	return []Alert{{Rule: "EDR-029", Severity: "medium", Reason: actor(p) + " created a link to " + e.From, Attack: []string{"T1552.001"}}}
}

// Signals that mean the program itself failed, as after a memory error.
var crashSignals = map[uint32]string{4: "SIGILL", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV"}

// --- connections ------------------------------------------------------------------------

func checkConnect(p *Proc, e Event) []Alert {
	return append(checkShellConnect(p, e), checkInternal(p, e)...)
}

func checkShellConnect(p *Proc, e Event) []Alert {
	a := e.Dest.Addr()
	if a.IsLoopback() || a.IsUnspecified() {
		return nil
	}
	if shells[p.Image] && p.Origin != "" { // a shell has no reason to open a connection itself
		return []Alert{{Rule: "EDR-008", Severity: "high", Reason: "a shell started by " + p.Origin + " opened a connection"}}
	}
	if p.Via != "" {
		return []Alert{{Rule: "EDR-008", Severity: "medium", Reason: p.Image + ", started by " + p.Via + " through a shell, opened a connection"}}
	}
	return nil
}

// Addresses where clouds hand out credentials to the machine that asks.
var metadata = map[netip.Addr]bool{
	netip.MustParseAddr("169.254.169.254"): true, // AWS, Azure, Google Cloud and others
	netip.MustParseAddr("169.254.170.2"):   true, // AWS containers
	netip.MustParseAddr("100.100.100.200"): true, // Alibaba Cloud
	netip.MustParseAddr("fd00:ec2::254"):   true,
}

var nat64, compatible, sixToFour = netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("::/96"), netip.MustParsePrefix("2002::/16")

// hiddenIPv4 returns the IPv4 address inside an IPv6 address made for the
// transition to IPv6 (NAT64, 6to4, IPv4-compatible).
func hiddenIPv4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() || a.IsUnspecified() || a.IsLoopback() {
		return a, false
	}
	b := a.As16()
	switch {
	case nat64.Contains(a), compatible.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return a, false
}

// checkInternal looks for services that are made to call internal addresses.
func checkInternal(p *Proc, e Event) []Alert {
	if p.Origin == "" {
		return nil
	}
	a := e.Dest.Addr()
	if v4, ok := hiddenIPv4(a); ok && (metadata[v4] || v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast()) {
		return []Alert{{Rule: "EDR-014", Severity: "high", Reason: actor(p) + " connected to the internal address " + v4.String() + " written as IPv6"}}
	}
	if metadata[a] && e.Dest.Port() != 53 { // on Google Cloud this is the DNS server too. Cloud libraries ask for credentials as well
		return []Alert{{Rule: "EDR-014", Severity: "medium", Reason: actor(p) + " connected to the cloud metadata service"}}
	}
	return nil
}

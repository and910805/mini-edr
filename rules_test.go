package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// start runs a chain of programs, each a child of the one before, and returns the last one.
// "=" in front of a name replaces the program before it in the same process.
func start(tree *Tree, chain ...string) *Proc {
	var p *Proc
	pid := uint32(100)
	for i, c := range chain {
		same := strings.HasPrefix(c, "=")
		args := strings.Split(strings.TrimPrefix(c, "="), "|")
		if i > 0 && !same {
			tree.Apply(Event{Type: evFork, PID: pid + 1, PPID: pid})
			pid++
		}
		file := args[0]
		if !strings.HasPrefix(file, "/") && !strings.HasPrefix(file, ".") {
			file = "/usr/bin/" + file
		}
		p = tree.Apply(Event{Type: evExec, PID: pid, PPID: pid - 1, File: file, Interp: file, Args: args, Cwd: "/srv"})
	}
	return p
}

func ruleLevels(alerts []Alert) (out []string) {
	for _, a := range alerts {
		out = append(out, a.Rule+" "+a.Severity)
	}
	return out
}

func repeat(s string, n int) []string { return slices.Repeat([]string{s}, n) }

func TestPrograms(t *testing.T) {
	const low1 = "EDR-001 low"
	tests := []struct {
		name  string
		chain []string
		want  []string // for the last program
	}{
		// Attacks and their variants.
		{"id behind six env", slices.Concat([]string{"node", "sh|-c|x"}, repeat("=env", 6), []string{"=id"}), []string{"EDR-003 high"}},
		{"id behind seventy env", slices.Concat([]string{"node", "sh|-c|x"}, repeat("=env", 70), []string{"=id"}), []string{"EDR-003 high"}},
		{"id behind seventy processes", slices.Concat([]string{"node", "sh|-c|x"}, repeat("nice", 70), []string{"id"}), []string{"EDR-003 high"}},
		{"busybox id", []string{"node", "sh|-c|x", "busybox|id"}, []string{"EDR-003 high"}},
		{"id without a shell", []string{"java", "=/usr/lib/jvm/lib/jspawnhelper", "=id"}, []string{"EDR-003 medium"}},
		{"Java 17 starts a shell", []string{"java", "/usr/lib/jvm/lib/jspawnhelper", "=sh|-c|x $(id)"}, []string{low1, "EDR-002 medium"}},
		{"perl becomes a shell", []string{"node", "sh|-c|x", "perl|-e|x", "=sh"}, []string{low1}},
		{"glibc 2.38 system()", []string{"php", "sh|-c|--|x `id`"}, []string{low1, "EDR-002 medium"}},
		{"database runs a command", []string{"postgres", "sh|-c|id", "id"}, []string{"EDR-003 high"}},
		{"git upload-pack", []string{"node", "git|fetch-pack|--upload-pack=touch /x|r"}, []string{"EDR-013 high"}},
		{"git upload-pack, separate", []string{"node", "git|ls-remote|--upload-pack|touch /x|r"}, []string{"EDR-013 high"}},
		{"git upload-pack, shortened", []string{"node", "git|ls-remote|--upload-p=touch /x|r"}, []string{"EDR-013 high"}},
		{"git clone -u", []string{"node", "git|clone|-u|touch /x|r"}, []string{"EDR-013 high"}},
		{"git ext transport", []string{"node", "git|clone|ext::sh -c x"}, []string{"EDR-013 high"}},
		{"git setting", []string{"node", "git|-c|core.sshCommand=touch /x|fetch"}, []string{"EDR-013 high"}},
		{"git setting with --config", []string{"node", "git|clone|--config=core.fsmonitor=touch /x|r"}, []string{"EDR-013 high"}},
		{"git ssh with a proxy command", []string{"node", "git|-c|core.sshCommand=ssh -o ProxyCommand=/tmp/x|fetch"}, []string{"EDR-013 high"}},
		{"tar checkpoint", []string{"python3", "tar|cf|x.tar|--checkpoint=1|--checkpoint-action=exec=sh x"}, []string{"EDR-013 high"}},
		{"tar checkpoint, separate", []string{"python3", "tar|cf|x.tar|--checkpoint-action|exec=sh x"}, []string{"EDR-013 high"}},
		{"tar -I", []string{"python3", "tar|-I|sh x|-xf|a"}, []string{"EDR-013 high"}},
		{"tar -Ivalue", []string{"python3", "tar|-Ish x|-xf|a"}, []string{"EDR-013 high"}},
		{"ssh proxy command", []string{"node", "ssh|-oProxyCommand=touch /x|h"}, []string{"EDR-013 high", "EDR-021 medium"}},
		{"ssh proxy command, separate", []string{"node", "ssh|-o|proxycommand touch /x|h"}, []string{"EDR-013 high", "EDR-021 medium"}},
		{"java agent", []string{"python3", "java|-javaagent:/srv/a.jar|-cp|x"}, []string{"EDR-013 medium"}},
		{"a shell that only names npm", []string{"node", "sh|-c|/srv/x #/npm", "git|clone|-u|touch /x|r"}, []string{"EDR-013 high"}},

		{"git clone -uvalue", []string{"node", "git|clone|-utouch /x|r"}, []string{"EDR-013 high"}},
		{"git clone -qu value", []string{"node", "git|clone|-qu|touch /x|r"}, []string{"EDR-013 high"}},
		{"git clone -cvalue", []string{"node", "git|clone|-ccore.sshCommand=touch /x|r"}, []string{"EDR-013 high"}},
		{"git ls-remote --exe", []string{"node", "git|ls-remote|--exe=touch /x|r"}, []string{"EDR-013 high"}},
		{"git grep -O", []string{"node", "git|grep|-Otouch /x|x"}, []string{"EDR-013 high"}},
		{"git grep --op", []string{"node", "git|grep|--op=touch /x|x"}, []string{"EDR-013 high"}},
		{"git credential helper of one server", []string{"node", "git|-c|credential.https://h.helper=!touch /x|fetch"}, []string{"EDR-013 high"}},
		{"git config sets a command", []string{"node", "git|config|core.sshCommand|touch /x"}, []string{"EDR-013 high"}},
		{"scp -S", []string{"node", "scp|-S|/srv/x|a|h:b"}, []string{"EDR-013 high", "EDR-021 medium"}},
		{"shell behind timeout", []string{"node", "timeout|5|sh|-c|x $(id)", "sh|-c|x $(id)"}, []string{low1, "EDR-002 medium"}},
		{"shell with -ce", []string{"node", "bash|-ce|x $(id)"}, []string{low1, "EDR-002 medium"}},
		{"busybox busybox id", []string{"node", "sh|-c|x", "busybox|busybox|id"}, []string{"EDR-003 high"}},
		{"coreutils in one file", []string{"node", "sh|-c|x", "coreutils|--coreutils-prog-shebang=id|/usr/bin/id"}, []string{"EDR-003 high"}},
		{"shell through the loader", []string{"node", "/lib64/ld-linux-x86-64.so.2|/bin/sh|-c|id"}, []string{low1, "EDR-015 low"}},

		// Tools and work of an administrator.
		{"scanner", []string{"node", "nmap|-sV|10.0.0.0/24"}, []string{"EDR-021 medium"}},
		{"scanner behind other programs", []string{"node", "sh|-c|x", "nice", "timeout|9|masscan", "masscan|10.0.0.0/8"}, []string{"EDR-021 medium"}},
		{"nc asks for a port", []string{"node", "nc|-z|db|5432"}, []string{"EDR-021 low"}},
		{"script to get more rights", []string{"node", "sh|./linpeas.sh"}, []string{low1, "EDR-021 high"}},
		{"miner under another name", []string{"node", "kworker|-o|stratum+tcp://pool:3333"}, []string{"EDR-025 high"}},
		{"new account", []string{"node", "useradd|x"}, []string{"EDR-022 medium"}},
		{"new job", []string{"node", "crontab|/srv/x"}, []string{"EDR-022 medium"}},
		{"looks at jobs", []string{"node", "crontab|-l"}, []string{"EDR-022 medium"}},
		{"git over ssh", []string{"node", "git|fetch", "ssh|git@host"}, nil},
		{"shell script with -i after its name", []string{"node", "sh|/srv/erl|-noinput|-i"}, []string{low1}},
		{"busybox shell for a person", []string{"node", "/bin/busybox|sh|-i"}, []string{low1, "EDR-027 high"}},
		{"shell for a person with an option", []string{"node", "bash|-o|pipefail|-i"}, []string{low1, "EDR-027 high"}},
		{"PostgreSQL sets up its files", []string{"postgres", "sh|-c|locale -a"}, []string{low1}},
		{"PostgreSQL starts something else", []string{"postgres", "sh|-c|x"}, []string{low1, "EDR-026 medium"}},
		{"encryption with gpg", []string{"node", "gpg|--batch|-c|/srv/x"}, []string{"EDR-022 medium"}},
		{"encryption with openssl", []string{"node", "openssl|enc|-aes-256-cbc|-in|x"}, []string{"EDR-022 medium"}},
		{"decryption with openssl", []string{"node", "openssl|enc|-d|-aes-256-cbc|-in|x"}, nil},
		{"certificate", []string{"node", "openssl|req|-new|-key|k"}, nil},
		{"zip with a password", []string{"node", "zip|--password|x|a.zip|b"}, []string{"EDR-022 medium"}},
		{"zip", []string{"node", "zip|-r|a.zip|b"}, nil},
		{"mining pool", []string{"node", "worker|-o|stratum+tcp://pool:1"}, []string{"EDR-025 high"}},
		{"kernel module", []string{"node", "insmod|/srv/x.ko"}, []string{"EDR-022 high"}},
		{"installs a package", []string{"node", "apt-get|install|-y|nmap"}, []string{"EDR-022 medium"}},
		{"asks for packages", []string{"node", "dpkg|-l"}, []string{"EDR-022 low"}},
		{"deletes a folder of the system", []string{"node", "rm|-rf|/usr/bin"}, []string{"EDR-022 high"}},
		{"deletes its own folder", []string{"node", "rm|-rf|/srv/app/cache|./x"}, nil},
		{"writes to a disk", []string{"node", "dd|if=/dev/zero|of=/dev/sda"}, []string{"EDR-022 high"}},
		{"stops the audit log", []string{"node", "systemctl|stop|auditd"}, []string{"EDR-024 high"}},
		{"stops another service", []string{"node", "service|cron|stop"}, []string{"EDR-022 medium"}},
		{"asks for a service", []string{"node", "systemctl|status|auditd"}, nil},
		{"removes firewall rules", []string{"node", "iptables|-F"}, []string{"EDR-024 high"}},
		{"kills the sensor", []string{"node", "pkill|-9|falco"}, []string{"EDR-024 high"}},
		{"kills its worker", []string{"node", "pkill|-9|worker"}, nil},
		{"searches for keys", []string{"node", "find|/|-name|id_rsa"}, []string{"EDR-023 medium"}},
		{"searches for passwords", []string{"node", "grep|-ri|password|/srv"}, []string{"EDR-023 medium"}},
		{"searches for setuid programs", []string{"node", "find|/|-perm|-4000"}, []string{"EDR-023 medium"}},
		{"searches for pages", []string{"node", "find|/srv|-name|*.html"}, nil},
		{"filters output", []string{"node", "grep|password"}, nil},
		{"terminal with Python", []string{"node", "python3|-c|import pty; pty.spawn('/bin/sh')"}, []string{"EDR-027 high"}},
		{"shell for a person", []string{"node", "bash|-i"}, []string{low1, "EDR-027 high"}},
		{"shell without history", []string{"node", "sh|-c|unset HISTFILE; x"}, []string{low1, "EDR-017 medium"}},
		{"Redis starts a program", []string{"redis-server", "sh|-c|x"}, []string{low1, "EDR-026 high"}},
		{"PostgreSQL starts a program", []string{"postgres", "sh|-c|x"}, []string{low1, "EDR-026 medium"}},
		{"PostgreSQL starts itself", []string{"postgres", "postgres|--single"}, nil},
		{"installation with a miner", []string{"node|/usr/bin/npm|i", "sh|-c|x", "xmrig"}, []string{"EDR-025 high"}},
		{"installation stops the sensor", []string{"python3|-m|pip|install|x", "pkill|falco"}, []string{"EDR-024 high"}},
		{"installation opens a shell for a person", []string{"node|/usr/bin/npm|i", "bash|-i"}, []string{"EDR-001 low", "EDR-027 high"}},
		{"installation uses these tools", []string{"node|/usr/bin/npm|i", "sh|-c|x", "chattr|x", "nc|h|1"}, nil},
		{"operator uses these tools", []string{"bash", "nmap|h"}, nil},

		{"way out of a container", []string{"node", "/srv/cdk|run"}, []string{"EDR-021 high"}},
		{"AWS CDK", []string{"node|/usr/local/bin/npx|cdk", "sh|-c|cdk deploy", "node|/srv/node_modules/.bin/cdk|deploy"}, nil},
		{"Medusa shop", []string{"node|/usr/bin/npm|start", "sh|-c|medusa start", "node|/srv/node_modules/.bin/medusa|start"}, nil},
		{"asks apk about a package", []string{"node", "apk|info|-e|curl"}, []string{"EDR-022 low"}},
		{"asks dpkg about a file", []string{"node", "dpkg|-S|/bin/ls"}, []string{"EDR-022 low"}},
		{"asks rpm about a package", []string{"node", "rpm|-q|-i|bash"}, []string{"EDR-022 low"}},
		{"base64 with openssl", []string{"node", "openssl|enc|-base64|-A"}, nil},
		{"encryption with another cipher", []string{"node", "openssl|camellia-256-cbc|-k|p"}, []string{"EDR-022 medium"}},
		{"command with the settings of a person", []string{"node", "bash|-i|-l|-c|node -p x"}, []string{low1, "EDR-027 medium"}},
		{"shell for a person after +O", []string{"node", "bash|+O|extglob|-i"}, []string{low1, "EDR-027 high"}},
		{"fail2ban", []string{"python3|/usr/bin/fail2ban-server|start", "sh|-c|iptables -D x", "iptables|-w|-D|f2b-sshd"}, nil},

		// Normal programs. The first ones were false alarms in version 0.0 or in the lab measurements.
		{"GitLab start", []string{"/opt/gitlab/embedded/bin/ruby|/opt/gitlab/embedded/bin/omnibus-ctl|reconfigure",
			"/opt/gitlab/embedded/bin/ruby|--disable-gems|/opt/gitlab/embedded/bin/chef-client", "sh|-c|stat $(readlink -f /x)"}, nil},
		{"venv activation", []string{"python3|app.py", "bash|-c|. v/bin/activate", "uname"}, []string{"EDR-003 low"}},
		{"n8n start", []string{"node|/usr/local/bin/n8n", "sh|-c|python3 --version"}, []string{low1}},
		{"browser start", []string{"node", "sh|/usr/bin/chromium", "uname|-m"}, []string{"EDR-003 low"}},
		{"script asks for its user", []string{"node", "sh|-c|x", "id|-u"}, []string{"EDR-003 low"}},
		{"script asks for its user name", []string{"node", "sh|-c|x", "id|-nu"}, []string{"EDR-003 low"}},
		{"shell arithmetic", []string{"node", "sh|-c|sleep $((2*3))"}, []string{low1}},
		{"cache action", []string{"node", "tar|-xf|c.tzst|-P|-C|/w|--use-compress-program|unzstd"}, nil},
		{"cache action with options", []string{"node", "tar|--use-compress-program=zstd -T0 --long=30|-cf|x"}, nil},
		{"tar checkpoint dots", []string{"node", "tar|cf|x|--checkpoint=100|--checkpoint-action=dot"}, nil},
		{"git with usual settings", []string{"node", "git|-c|core.hooksPath=/dev/null|-c|core.sshCommand=ssh -i /k -o BatchMode=yes|fetch|--upload-pack=git-upload-pack|r"}, nil},
		{"git path option", []string{"node", "git|--exec-path=/usr/lib/git-core|status"}, nil},
		{"ssh options", []string{"node", "ssh|-o|StrictHostKeyChecking=no|-oProxyCommand=none|h"}, []string{"EDR-021 medium"}},
		{"supervisor", []string{"python3|/usr/bin/supervisord", "sh|-c|x $(date)"}, nil},
		{"supervised service", []string{"python3|/usr/bin/supervisord", "node|s.js", "sh|-c|x"}, []string{low1}},
		{"operator", []string{"sh", "id"}, nil},
		{"git config only asks", []string{"python3", "git|config|--get|core.hooksPath"}, nil},
		{"git config sets a usual value", []string{"node", "git|config|--local|core.sshCommand|ssh -i /k"}, nil},
		{"git grep with a pager", []string{"node", "git|grep|-Oless|x"}, nil},
		{"git commit about a setting", []string{"node", "git|commit|-m|core.editor"}, nil},
		{"service named frontend", []string{"node|/app/frontend", "sh|-c|x"}, []string{low1}},
		{"health check", []string{"node", "sh|-c|curl -f http://localhost/ || exit 1"}, []string{low1}},
		{"backup", []string{"python3|backup.py", "pg_dump|-h|db|app"}, nil},
		{"debconf", []string{"perl|/usr/share/debconf/frontend|x.postinst", "sh|x.postinst", "useradd|x"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ruleLevels(checkExec(start(NewTree(), tt.chain...))); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInstaller(t *testing.T) {
	for chain, want := range map[string]bool{
		"node|/usr/bin/npm|i":                        true,
		"node|/usr/bin/npm|ci > sh|-c|x > node|x.js": true,
		"node|/usr/bin/yarn.js|--frozen-lockfile":    true,
		"python3|-m|venv|v":                          true,
		"python3|-m|pip|install|x":                   true,
		"python3|/usr/bin/pip3.13|install|x":         true,
		"uv|pip|install|x":                           true,
		"bun|install":                                true,
		"ruby|/usr/bin/bundle|install":               true,
		"php|/usr/bin/composer|install":              true,
		"node|/usr/bin/npx|x":                        true,
		"node|/usr/bin/npm|--prefix|client|install":  true,
		"node|/usr/bin/yarn.js|--cwd|web|install":    true,
		"php|/usr/bin/composer|-d|/app|install":      true,
		"node|/usr/bin/pnpm|-w|add|x":                true,
		"node|/usr/bin/npm|-w|web|install":           true,
		"node|/usr/bin/npm|--prefix|install|start":   false,
		"node|/usr/bin/npx|x > sh|-c|x > node|x.js":  false,
		"node|/usr/bin/npm|start":                    false,
		"node|/usr/bin/npm|start > sh|-c|x > node|s": false,
		"node|/usr/bin/yarn.js|dev > node|s.js":      false,
		"ruby|/usr/bin/bundle|exec|puma":             false,
		"python3|evil.py|npm|i":                      false,
		"sh|-c|x #/npm|i":                            false,
		"sh|x.sh|npm|install":                        false,
		"node|s.js":                                  false,

		// The words behind code, and behind options that can hold it, are chosen by whoever wrote the code.
		"python3|-c|x #/npm|i":                                 false,
		"python3|-cx|/usr/bin/npm|i":                           false,
		"python3|-Ic|x|/usr/bin/npm|i":                         false,
		"python3|-c|-1;x|-m|pip|install":                       false,
		"python3|-|/usr/bin/npm|i":                             false,
		"python3|-i|/usr/bin/pip|install":                      false,
		"python3|-X|pycache_prefix=/tmp|/usr/bin/pip|install":  false,
		"python3|-W|ignore::evil.X|/usr/bin/pip|install":       false,
		"python3|-W|/usr/bin/pip|x.py|install":                 false,
		"python3|venv|x":                                       false,
		"python3|-m|x.pip|install":                             true, // a folder of the program: see EDR-006 for written ones
		"python3|-Im|pip|install|x":                            true,
		"python3|-mpip|install|x":                              true,
		"python3|-u|-W|ignore|-m|pip|install|x":                true,
		"python3|-m|pip|list":                                  false,
		"node|-e|x //npm|i":                                    false,
		"node|--eval=x|/usr/bin/npm|i":                         false,
		"node|-pe|x|/usr/bin/npm|i":                            false,
		"node|-r|/tmp/x.js|/usr/bin/npm|i":                     false,
		"node|--import=/tmp/x.mjs|/usr/bin/npm|i":              false,
		"node|--title|/usr/bin/npm|x.js|i":                     false,
		"node|-|/usr/bin/npm|i":                                false,
		"node|--max-old-space-size=4096|/usr/bin/npm|ci":       true,
		"node|--no-warnings|/usr/lib/npm/bin/npm-cli.js|ci":    true,
		"node|/srv/.yarn/releases/yarn-4.1.0.cjs|install":      true,
		"node|/usr/lib/corepack/dist/pnpm.js|i":                true,
		"perl|-e|x #/npm|i":                                    false,
		"perl|-MEvil|/usr/bin/npm|i":                           false,
		"ruby|-e|x #/gem|install":                              false,
		"ruby|-r./x|/usr/bin/gem|install":                      false,
		"ruby|-S|gem|install|x":                                true, // from PATH
		"php|-r|x; #/composer|install":                         false,
		"php|-d|auto_prepend_file=/tmp/x|/usr/bin/composer|i":  false,
		"php|-d|memory_limit=-1|/usr/bin/composer.phar|update": true,
		"bun|--eval=x|install":                                 false,
		"bun|-e|x|install":                                     false,
		"bun|--cwd|web|install":                                true,
		"deno|eval|x|install":                                  false,
		"ls|/usr/bin/npm|i":                                    false,
		"java|npm|i":                                           false, // the class "npm"
		strings.Join(append([]string{"node|/usr/bin/npm|i"}, repeat("nice", 70)...), " > "): true,
	} {
		if got := start(NewTree(), strings.Split(chain, " > ")...).Installer; got != want {
			t.Errorf("%s: %v", shorten(chain, 60), got)
		}
	}
}

func TestService(t *testing.T) {
	tree := NewTree()
	tree.services = set("myapp")
	for name, want := range map[string]bool{"node": true, "python3.13": true, "python3.13t": true, "php-fpm8.3": true, "postgres": true, "beam.smp": true,
		"httpd.worker": true, "myapp": true, "bash": false, "nodemon": false, "postgres_exporter": false, "javac": false, "runc": false} {
		if got := start(tree, name).Service; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestFiles(t *testing.T) {
	tests := []struct {
		by   []string
		e    Event
		want []string
	}{
		{[]string{"php"}, rename(0, 5, "/tmp/php945iodcdtcje7gaQQGo", "/srv/up/x.pHp"), []string{"EDR-010 high"}}, // the longer name of PHP 8.4
		{[]string{"php"}, rename(0, 5, "/tmp/php945iodcdtcje7gaQQGo", "/srv/up/x.png"), nil},
		{[]string{"node"}, write(0, 5, "/srv/x.PHP5"), []string{"EDR-005 medium"}},
		{[]string{"node"}, write(0, 5, "/srv/libx.so.1.2"), []string{"EDR-005 medium"}},
		{[]string{"node"}, write(0, 5, "/srv/x.json"), nil},
		{[]string{"python3"}, write(0, 5, "/srv/json.pyc"), []string{"EDR-005 medium"}},
		{[]string{"python3"}, write(0, 5, "/srv/__pycache__/x.cpython-313.pyc"), nil},
		{[]string{"node|/usr/bin/npm|start", "sh|-c|x", "node|s.js"}, write(0, 5, "/srv/x.php"), []string{"EDR-005 medium"}},
		{[]string{"node|/usr/bin/npm|i"}, write(0, 5, "/srv/x.js"), nil},
		{[]string{"perl|-T|/usr/sbin/adduser"}, write(0, 5, "/etc/passwd"), nil},
		{[]string{"node"}, write(0, 5, "/etc/pam.d/sshd"), []string{"EDR-004 high"}},
		{[]string{"node"}, write(0, 5, "/proc/7/mem"), []string{"EDR-016 medium"}},
		{[]string{"node"}, rename(0, 5, "/etc/shadow", "/srv/a"), []string{"EDR-012 high"}}, // a hard link
	}
	for _, tt := range tests {
		p := start(NewTree(), tt.by...)
		got := checkFile(p, tt.e)
		if tt.e.Type == evRename {
			got = checkRename(p, tt.e)
		}
		if !slices.Equal(ruleLevels(got), tt.want) {
			t.Errorf("%s %s: got %q, want %q", tt.by, tt.e.Path, ruleLevels(got), tt.want)
		}
	}
	p := start(NewTree(), "sh")
	e := write(0, 5, "/proc/sys/kernel/core_pattern")
	if got := checkFile(p, e); got != nil {
		t.Errorf("core_pattern on the host: %v", got)
	}
	p.Container = "0123456789ab"
	if got := ruleLevels(checkFile(p, e)); !slices.Equal(got, []string{"EDR-016 high"}) {
		t.Errorf("core_pattern in a container: %q", got)
	}
}

func TestReads(t *testing.T) {
	for _, tt := range []struct{ by, file, want string }{
		{"node", "/etc/shadow", "EDR-012 high"},
		{"node", "/etc/shadow-", "EDR-012 high"},
		{"node", "/proc/1/environ", "EDR-012 medium"},
		{"node", "/proc/1/task/1/environ", "EDR-012 medium"},
		{"node", "/root/.config/gcloud/application_default_credentials.json", "EDR-012 medium"},
		{"node", "/root/.npmrc", "EDR-012 medium"},
		{"node|/usr/bin/npm|start", "/root/.npmrc", ""},
		{"node", "/root/.ssh/id_ed25519", "EDR-012 medium"},
		{"node > ssh|h", "/root/.ssh/id_ed25519", ""},
		{"node > bash", "/root/.bash_history", ""},
		{"node > cat", "/root/.bash_history", "EDR-012 medium"},
		{"node > gpasswd", "/etc/gshadow", ""},
		{"node > /tmp/gpasswd", "/etc/gshadow", "EDR-012 high"},
		{"node", "/srv/token", ""},
		{"cat", "/etc/shadow", ""},
	} {
		p := start(NewTree(), strings.Split(tt.by, " > ")...)
		if got := strings.Join(ruleLevels(checkRead(p, tt.file)), ""); got != tt.want {
			t.Errorf("%s reads %s: %q, want %q", tt.by, tt.file, got, tt.want)
		}
	}
}

func TestAttackIDs(t *testing.T) {
	valid := regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	p := start(NewTree(), "node", "sh|-c|x", "id")
	for rule, paths := range map[string][]string{
		"EDR-001": nil, "EDR-002": nil, "EDR-003": nil, "EDR-005": nil, "EDR-006": nil, "EDR-008": nil, "EDR-009": nil, "EDR-010": nil, "EDR-011": nil,
		"EDR-013": nil, "EDR-014": nil, "EDR-015": nil,
		"EDR-004": {"/etc/cron.d/x T1053.003", "/root/.ssh/authorized_keys T1098.004", "/etc/passwd T1098", "/root/.bashrc T1546.004", "/usr/bin/crond T1554",
			"/etc/ld.so.preload T1574.006", "/etc/systemd/system/x.service T1543.002", "/etc/sudoers.d/x T1548.003"},
		"EDR-012": {"/etc/shadow T1003.008", "/proc/1/environ T1552", "/root/.ssh/id_rsa T1552.004", "/root/.netrc T1552.001"},
		"EDR-016": {"/proc/sys/kernel/core_pattern T1611", "/proc/5/mem T1055.009"},
	} {
		if paths == nil {
			paths = []string{" "}
		}
		for _, x := range paths {
			file, want, _ := strings.Cut(x, " ")
			ids := attack(rule, p, Event{Path: file})
			if len(ids) == 0 || slices.ContainsFunc(ids, func(id string) bool { return !valid.MatchString(id) }) || want != "" && ids[0] != want {
				t.Errorf("%s %s: %q", rule, file, ids)
			}
		}
	}
	if got := sigmaAttack([]string{"attack.execution", "attack.t1059.004", "cve.2021-1"}); !slices.Equal(got, []string{"T1059.004"}) {
		t.Errorf("Sigma tags: %q", got)
	}
}

// Every rule is described in both languages, and nothing else is.
func TestRulesAreDescribed(t *testing.T) {
	heading := regexp.MustCompile(`(?m)^### (EDR-\d+)$`)
	for _, name := range []string{"docs/rules.md", "docs/rules.en.md"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for _, m := range heading.FindAllStringSubmatch(string(text), -1) {
			got = append(got, m[1])
		}
		slices.Sort(got)
		for i := 1; i <= ownRules; i++ {
			want = append(want, fmt.Sprintf("EDR-%03d", i))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s describes %q", name, got)
		}
		for _, rule := range want {
			if link := fmt.Sprintf("| [%s](#%s) |", rule, strings.ToLower(rule)); strings.Count(string(text), link) != 1 {
				t.Errorf("%s: the overview needs one row that starts with %q", name, link)
			}
		}
	}
}

func TestExceptions(t *testing.T) {
	list, err := LoadExceptions("exceptions.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sigma, err := LoadSigma()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if strings.HasPrefix(x.Rule, "sigma:") && !sigma.Has(x.Rule) {
			t.Errorf("the example names the unknown rule %s", x.Rule)
		}
	}
	raised := func(command ...string) (found bool, suppressed uint64) {
		g := NewEngine(sigma, &Intel{})
		g.exceptions = list
		g.Handle(exec(10, 1, "/usr/local/bin/node", "node", "/srv/deploy.js"))
		g.Handle(fork(11, 10))
		_, alerts := g.Handle(exec(11, 10, "/usr/bin/scp", command...))
		return slices.ContainsFunc(alerts, func(a Alert) bool { return a.Rule == "EDR-021" }), g.suppressed
	}
	if found, n := raised("scp", "-r", "/srv/release", "deploy@web1:/srv/www"); found || n != 1 {
		t.Errorf("the known deployment: raised %v, suppressed %d", found, n)
	}
	if found, _ := raised("scp", "-r", "/srv/release", "deploy@web1:/srv/www", "x@192.0.2.1:/"); !found {
		t.Error("a longer command was suppressed too")
	}

	g := NewEngine(sigma, &Intel{})
	g.exceptions = list
	g.Handle(exec(10, 1, "/usr/bin/php-fpm", "php-fpm"))
	if _, a := g.Handle(write(10, 5, "/var/www/app/cache/a.php")); len(a) != 0 {
		t.Errorf("cache file: %v", a)
	}
	if _, a := g.Handle(write(10, 6, "/var/www/app/public/x.php")); len(a) != 1 {
		t.Errorf("web shell after a cache file: %v", a)
	}

	x := Exception{Rule: "R", command: regexp.MustCompile(".*")}
	if x.matches(Alert{Rule: "R"}, &Proc{Truncated: true}, Event{}) {
		t.Error("matched a command line that was cut off")
	}

	for name, text := range map[string]string{
		"no reason": "- rule: EDR-001\n", "unknown field": "- {rule: EDR-001, why: x, user: y}\n", "bad pattern": "- {rule: EDR-001, why: x, chain: '('}\n", "no list": "rule: x\n",
	} {
		f := filepath.Join(t.TempDir(), "x.yaml")
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadExceptions(f); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// The kernel reports a script with its own name and that of its interpreter.
func TestToolsInPython(t *testing.T) {
	tree := NewTree()
	start(tree, "java|-jar|ci.jar")
	tree.Apply(Event{Type: evFork, PID: 101, PPID: 100})
	tree.Apply(Event{Type: evExec, PID: 101, PPID: 100, File: "/usr/bin/ansible", Interp: "/usr/bin/python3", Args: []string{"/usr/bin/python3", "/usr/bin/ansible", "all"}})
	tree.Apply(Event{Type: evFork, PID: 102, PPID: 101})
	if got := checkExec(tree.Apply(exec(102, 101, "/usr/bin/ssh", "ssh", "h"))); got != nil {
		t.Errorf("ansible starts ssh: %v", got)
	}

	tree.Apply(Event{Type: evFork, PID: 103, PPID: 100})
	p := tree.Apply(Event{Type: evExec, PID: 103, PPID: 100, File: "/usr/bin/dnf", Interp: "/usr/bin/python3", Args: []string{"/usr/bin/python3", "/usr/bin/dnf", "install", "-y", "git"}})
	if got := append(ruleLevels(checkExec(p)), ruleLevels(checkFile(p, write(103, 5, "/usr/bin/git")))...); !slices.Equal(got, []string{"EDR-022 medium"}) {
		t.Errorf("dnf installs a program: %q", got)
	}
}

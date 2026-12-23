package main

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Programs that a service has little reason to start. The rules in this file apply to
// everything that a service started, however many programs are in between, except
// installations by package managers.

// kinds of programs in EDR-021, by name, with their ATT&CK technique
var intruderTools = func() map[string]Alert {
	m := map[string]Alert{}
	add := func(severity, what, technique string, names ...string) {
		for _, n := range names {
			m[n] = Alert{Rule: "EDR-021", Severity: severity, Reason: what, Attack: []string{technique}}
		}
	}
	add("medium", "a network scanner", "T1046", "nmap", "masscan", "zmap", "rustscan", "naabu", "unicornscan", "hping3", "fscan", "arp-scan", "netdiscover",
		"nikto", "sqlmap", "gobuster", "ffuf", "feroxbuster", "dirb", "wfuzz", "nuclei", "enum4linux", "smbmap", "kube-hunter")
	add("medium", "a tool that records network traffic", "T1040", "tcpdump", "tshark", "dumpcap", "ngrep", "tcpflow", "ettercap", "bettercap", "dsniff")
	add("medium", "a tool for raw connections", "T1095", "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "inetutils-telnet", "telnet.netkit", "pwncat")
	add("medium", "a tunnel", "T1572", "chisel", "ngrok", "frpc", "frps", "gost", "ligolo", "ligolo-ng", "cloudflared", "iodine", "dnscat", "dns2tcpc", "sshuttle", "autossh", "devtunnel", "bore", "rathole")
	add("medium", "a tool that hides the origin of connections", "T1090", "proxychains", "proxychains4", "torsocks", "tor", "redsocks", "3proxy")
	add("medium", "a tool that copies files between machines", "T1105", "scp", "sftp", "ftp", "tnftp", "inetutils-ftp", "tftp", "lftp", "ncftp", "smbclient")
	add("medium", "a program that runs commands on another machine", "T1021.004", "ssh", "dbclient", "rsh", "rlogin", "rexec")
	add("high", "a tool that guesses passwords", "T1110", "hydra", "medusa", "ncrack", "patator", "crowbar", "john", "hashcat", "kerbrute", "crackmapexec", "netexec", "nxc")
	add("medium", "a tool that enters passwords for ssh", "T1110", "sshpass")
	add("high", "a tool that looks for ways to more rights", "T1082", "linpeas", "linpeas.sh", "linenum.sh", "lse.sh", "les.sh", "linux-exploit-suggester.sh", "pspy", "pspy32", "pspy64", "traitor")
	add("high", "a tool that looks for ways out of a container", "T1611", "deepce.sh", "amicontained", "cdk", "peirates", "kubeletctl", "botb")
	add("high", "a tool that steals passwords", "T1003", "mimipenguin", "mimipenguin.sh", "mimipy", "lazagne", "laZagne.py", "secretsdump.py", "responder")
	add("high", "a crypto miner", "T1496.001", "xmrig", "xmr-stak", "xmr-stak-cpu", "minerd", "cpuminer", "cpuminer-multi", "ethminer", "nbminer", "t-rex", "lolminer", "ccminer", "kinsing", "kdevtmpfsi")
	return m
}()

var reMining = regexp.MustCompile(`(?i)\bstratum\d*\+(tcp|udp|ssl|tls|ws)|--donate-level\b|\b(cryptonight|randomx)\b`)

// checkTool looks for programs that intruders bring along or use to look around.
func checkTool(p *Proc) []Alert {
	a, ok := intruderTools[p.Image]
	for _, script := range []string{p.File, p.command.script, p.Link} {
		if name := path.Base(script); !ok && !(npmNames[name] && script != p.Path) {
			a, ok = intruderTools[name]
		}
	}
	if !ok && !shells[p.Image] && slices.ContainsFunc(p.Args, reMining.MatchString) { // under any name
		a, ok = intruderTools["xmrig"], true
	}
	if !ok {
		return nil
	}
	if p.Image == "ssh" && startedBy(p, sshUsers) {
		return nil
	}
	if a.Attack[0] == "T1095" && slices.ContainsFunc(p.Args, func(s string) bool {
		return strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "--") && strings.Contains(s, "z")
	}) {
		a.Severity = "low" // only asks whether a port is open, as in "nc -z db 5432"
	}
	if a.Attack[0] == "T1496.001" {
		a.Rule = "EDR-025"
	}
	a.Reason = p.Origin + " started " + a.Reason + " (" + p.Image + ")"
	return []Alert{a}
}

// Scripts of well-known npm packages with the name of such a tool: AWS CDK, Medusa shop.
var npmNames = set("cdk", "medusa")

// Programs that use ssh for their own connections.
var sshUsers = set("git", "rsync", "scp", "sftp", "hg", "svn", "ansible", "ansible-playbook", "sshfs", "borg")

func startedBy(p *Proc, names map[string]bool) bool {
	for q := p.Parent(); q != nil && q.Origin == p.Origin; q = q.Parent() {
		if names[q.Image] || names[path.Base(q.File)] || strings.HasPrefix(q.Image, "git-") {
			return true
		}
	}
	return false
}

// --- administration ---------------------------------------------------------------------

var (
	reDisk      = regexp.MustCompile(`^of=/dev/(sd|hd|vd|xvd|nvme|mmcblk|dm-|mapper/|md)`)
	reTopFolder = regexp.MustCompile(`^/(\*|(bin|boot|etc|home|lib|lib64|opt|root|sbin|srv|usr|var|usr/bin|usr/lib|var/lib)(/\*?)?)?$`)
	// Programs that watch, protect or record.
	reProtection = regexp.MustCompile(`(?i)^(k?auditd?|(r?sys)?log(d|-ng)?|rsyslogd?|syslogd?|systemd-journald|journald|falco\S*|sysmon|osqueryd?|falcon-\S+|crowdstrike\S*|cb(daemon|agentd|sensor)|clamd?|clamav\S*|freshclam` +
		`|wazuh\S*|ossec\S*|fail2ban\S*|apparmor|selinux\S*|ufw|firewalld|iptables|nftables|mdatp|ds_agent|sophos\S*|esets?|kesl\S*|sentinel\S*|tetragon|tracee\S*|mini-edr|suricata|snort|samhain` +
		`|elastic-(agent|endpoint)|(audit|file|packet)beat|aliyun\S*|aegis\S*|cloudmonitor|nessus\S*|qualys\S*)(\.service)?$`)
	reFirewall = regexp.MustCompile(`(?i)^(ufw|firewalld|iptables|nftables)(\.service)?$`)
)

func has(args []string, options ...string) bool {
	return slices.ContainsFunc(args, func(a string) bool { return slices.Contains(options, a) })
}

// words returns the arguments that are not options.
func words(args []string) (out []string) {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

// checkAdmin looks for work of an administrator, done by a service.
func checkAdmin(p *Proc) []Alert {
	args := p.Args[min(1, len(p.Args)):]
	w := words(args)
	first, second := "", ""
	if len(w) > 0 {
		first = w[0]
	}
	if len(w) > 1 {
		second = w[1]
	}
	alert := func(severity, what, technique string) []Alert {
		return []Alert{{Rule: "EDR-022", Severity: severity, Reason: p.Origin + " " + what + " (" + p.Image + ")", Attack: []string{technique}}}
	}
	off := func(what, technique string) []Alert {
		return []Alert{{Rule: "EDR-024", Severity: "high", Reason: p.Origin + " " + what + " (" + p.Image + ")", Attack: []string{technique}}}
	}
	protection := func(name string) []Alert {
		if reFirewall.MatchString(name) {
			return off("stopped the firewall "+name, "T1686")
		}
		return off("stopped the protection "+name, "T1685")
	}

	if name := path.Base(p.File); packageTools[name] || packageTools[p.Image] { // dnf is a script for Python
		if !packageTools[name] {
			name = p.Image
		}
		q := p.Parent()
		switch {
		case q != nil && installsPackages(q): // apt-get starts dpkg
			return nil
		case changesPackages(name, p.Args):
			return alert("medium", "changed the installed programs of the system", "T1105")
		}
		return alert("low", "started the package manager of the system", "T1518")
	}
	switch p.Image {
	case "useradd", "adduser", "newusers":
		return alert("medium", "added an account", "T1136.001")
	case "usermod", "passwd", "chpasswd", "gpasswd", "groupadd", "groupmod", "addgroup", "chage", "chsh", "vipw", "vigr":
		return alert("medium", "changed accounts", "T1098")
	case "userdel", "deluser", "groupdel", "delgroup":
		return alert("medium", "removed an account", "T1531")
	case "visudo":
		return alert("medium", "changed who may use sudo", "T1548.003")
	case "setcap":
		return alert("medium", "gave a program more rights", "T1548.001")
	case "chattr":
		return alert("medium", "changed whether files can be changed", "T1222.002")

	case "crontab":
		if has(args, "-l") {
			return alert("medium", "looked at scheduled jobs", "T1053.003")
		}
		return alert("medium", "changed scheduled jobs", "T1053.003")
	case "at", "batch":
		return alert("medium", "planned a job", "T1053.002")
	case "systemd-run":
		if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--on-") }) {
			return alert("medium", "planned a job", "T1053.006")
		}
		return alert("medium", "started a system service", "T1569.002")
	case "systemctl", "service", "rc-service", "invoke-rc.d", "update-rc.d", "chkconfig", "rc-update", "initctl":
		action, unit := first, second
		if p.Image != "systemctl" && !slices.Contains([]string{"start", "stop", "off", "on", "add", "del", "restart"}, first) { // "service nginx stop"
			action, unit = second, first
		}
		switch action {
		case "stop", "disable", "mask", "kill", "off", "remove", "del":
			for _, u := range append(w[min(2, len(w)):], unit) {
				if reProtection.MatchString(u) {
					return protection(u)
				}
			}
			return alert("medium", "stopped a system service", "T1489")
		case "start", "restart", "enable", "reenable", "link", "edit", "daemon-reload", "on", "add", "defaults":
			return alert("medium", "changed system services", "T1543.002")
		}

	case "insmod", "modprobe", "rmmod":
		return alert("high", "changed the modules of the kernel", "T1547.006")
	case "shutdown", "reboot", "poweroff", "halt", "telinit":
		return alert("high", "tried to stop the machine", "T1529")
	case "nsenter":
		return alert("high", "entered the namespaces of another process", "T1611")
	case "unshare", "chroot", "pivot_root", "debugfs":
		return alert("medium", "changed what a program sees of the system", "T1611")
	case "mount":
		if len(w) > 0 {
			return alert("medium", "mounted something", "T1611")
		}
	case "gpg", "gpg2", "openssl", "zip", "7z", "7za", "7zz", "7zr", "rar", "ccrypt", "ccencrypt", "mcrypt", "age":
		if encrypts(p.Image, args) {
			return alert("medium", "encrypted something with a password", "T1486")
		}
	case "wg":
		if first == "showconf" || first == "show" && has(w, "private-key", "preshared-keys", "dump") {
			return alert("medium", "showed the keys of WireGuard", "T1552.004")
		}
	case "docker", "podman", "nerdctl", "ctr", "crictl", "kubectl", "oc", "helm", "kubeadm":
		switch {
		case has(w, "exec", "attach", "cp"):
			return alert("medium", "ran something in another container", "T1609")
		case has(w, "run", "create", "apply", "install"):
			return alert("medium", "started a container", "T1610")
		case len(w) > 0 && first != "version":
			return alert("medium", "looked at containers", "T1613")
		}

	case "shred", "wipe", "srm":
		return alert("medium", "destroyed the content of files", "T1485")
	case "wipefs", "mkfs", "mke2fs", "mkfs.ext4", "mkfs.xfs", "blkdiscard":
		return alert("high", "erased a disk", "T1561")
	case "dd":
		if slices.ContainsFunc(args, reDisk.MatchString) {
			return alert("high", "wrote directly to a disk", "T1561")
		}
	case "rm":
		if (has(args, "--recursive") || slices.ContainsFunc(args, func(a string) bool {
			return !strings.HasPrefix(a, "--") && strings.HasPrefix(a, "-") && strings.ContainsAny(a, "rR")
		})) &&
			slices.ContainsFunc(w, func(a string) bool { return reTopFolder.MatchString(absolute(p.Cwd, a)) }) {
			return alert("high", "deleted a folder of the system", "T1485")
		}
	case "touch": // also done by builds
		if slices.ContainsFunc(args, func(a string) bool {
			return a == "--date" || strings.HasPrefix(a, "--date=") || strings.HasPrefix(a, "--reference") || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a, "tdr")
		}) {
			return alert("low", "set the time of a file", "T1070.006")
		}

	case "iptables", "ip6tables", "iptables-legacy", "iptables-nft", "nft", "xtables-nft-multi":
		if has(args, "-F", "--flush", "-X", "--delete-chain", "-D", "--delete") || p.Image == "nft" && has(w, "flush", "delete") ||
			has(args, "-P", "--policy") && has(args, "ACCEPT") {
			return off("removed firewall rules", "T1686")
		}
		if has(args, "-A", "-I", "-P", "-N", "-R", "--append", "--insert") || p.Image == "nft" && has(w, "add", "insert") {
			return []Alert{{Rule: "EDR-024", Severity: "medium", Reason: p.Origin + " changed firewall rules (" + p.Image + ")", Attack: []string{"T1686"}}}
		}
	case "ufw", "firewall-cmd":
		if has(w, "disable", "reset", "delete") || has(args, "--panic-off") || slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--remove-") }) {
			return off("removed firewall rules", "T1686")
		}
	case "setenforce", "aa-teardown", "aa-disable", "aa-complain":
		if p.Image != "setenforce" || first == "0" || strings.EqualFold(first, "permissive") {
			return off("switched off access control", "T1685")
		}
	case "auditctl":
		if has(args, "-D", "-d", "-e0") || has(args, "-e") && first == "0" {
			return off("switched off the audit log", "T1685")
		}
	case "kill", "pkill", "killall":
		for _, name := range w {
			if reProtection.MatchString(path.Base(name)) {
				return protection(name)
			}
		}
	}
	return nil
}

var (
	reCipher = regexp.MustCompile(`^(aes-|des|camellia|aria-|sm4|bf|cast|rc2|rc4|seed|idea|chacha20)`)
	encodes  = set("-e", "-a", "-A", "-base64", "-in", "-out", "-n", "-v", "-z", "-debug", "-bufsize") // "openssl enc" with only these does not encrypt
)

// encrypts tells whether a program was asked to encrypt with a password, not for a receiver or a certificate.
func encrypts(program string, args []string) bool {
	option := func(match func(string) bool) bool { return slices.ContainsFunc(args, match) }
	switch program {
	case "gpg", "gpg2":
		return option(func(a string) bool {
			return a == "--symmetric" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "c")
		})
	case "openssl":
		if len(args) == 0 || has(args, "-d", "-list", "-ciphers") {
			return false
		}
		return reCipher.MatchString(args[0]) || args[0] == "enc" && option(func(a string) bool { return strings.HasPrefix(a, "-") && !encodes[a] })
	case "zip":
		return option(func(a string) bool {
			return a == "--encrypt" || strings.HasPrefix(a, "--password") || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a, "eP")
		})
	case "7z", "7za", "7zz", "7zr", "rar":
		return len(args) > 0 && args[0] == "a" && option(func(a string) bool { return strings.HasPrefix(a, "-p") || strings.HasPrefix(a, "-hp") })
	case "age":
		return has(args, "-p", "--passphrase")
	}
	return !has(args, "-d", "--decrypt")
}

// --- searching for secrets ---------------------------------------------------------------

var (
	searchers = set("find", "fd", "fdfind", "locate", "plocate", "mlocate", "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack")
	rePrivate = regexp.MustCompile(`(?i)id_(rsa|dsa|ecdsa|ed25519)|PRIVATE.?KEY|BEGIN (RSA|DSA|EC|OPENSSH|PGP)|\.(pem|key|ppk|pfx|p12|jks|keystore|asc|gpg|ovpn)\b|(^|[/*])\.?ssh\b|authorized_keys|known_hosts|wireguard|wg\d*\.conf`)
	reSecrets = regexp.MustCompile(`(?i)passw(or)?d|passwd|credential|secret|api.?key|access.?key|auth.?token|\bAKIA|\.(aws|azure|kube|oci|docker|terraform\w*|netrc|pgpass|my\.cnf|mongorc\S*|npmrc|pypirc|htpasswd|env|envrc|kdbx|vault-token|dockercfg|boto|s3cfg)\b` +
		`|kubeconfig|wp-config|gcloud|tfstate|\.git-credentials|gitlab-ci|\.drone\.yml|/etc/(mysql|redis|kubernetes|openvpn)\b`)
	reSetuid = regexp.MustCompile(`^[-/+]?0?[24567][0-7]{3}$|[ug][+=]\w*s`)
)

// checkSearch looks for a search for keys, passwords and setuid programs.
func checkSearch(p *Proc) []Alert {
	if p.Image == "getcap" {
		return []Alert{{Rule: "EDR-023", Severity: "medium", Reason: p.Origin + " searched for programs with special rights (getcap)", Attack: []string{"T1548.001"}}}
	}
	if !searchers[p.Image] || len(p.Args) < 2 {
		return nil
	}
	var wanted []string
	if p.Image == "find" { // the folders to search are not what is searched for, except when they hold secrets
		for i, a := range p.Args[1:] {
			switch a {
			case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex":
				if i+2 < len(p.Args) && (i == 0 || !has(p.Args[i:i+1], "!", "-not")) {
					wanted = append(wanted, p.Args[i+2])
				}
			case "-perm":
				if i+2 < len(p.Args) && reSetuid.MatchString(p.Args[i+2]) {
					return []Alert{{Rule: "EDR-023", Severity: "medium", Reason: p.Origin + " searched for setuid programs", Attack: []string{"T1548.001", "T1083"}}}
				}
			}
			if strings.HasPrefix(a, "/") {
				wanted = append(wanted, a)
			}
		}
	} else if strings.Contains(p.Image, "grep") && !slices.ContainsFunc(p.Args[1:], func(a string) bool {
		return a == "--recursive" || a == "--dereference-recursive" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a, "rR")
	}) {
		return nil // looks at one file, or at the output of another program
	} else {
		wanted = p.Args[1:]
	}
	text := strings.Join(wanted, "\n")
	switch {
	case rePrivate.MatchString(text):
		return []Alert{{Rule: "EDR-023", Severity: "medium", Reason: p.Origin + " searched for private keys (" + p.Image + ")", Attack: []string{"T1552.004"}}}
	case reSecrets.MatchString(text):
		return []Alert{{Rule: "EDR-023", Severity: "medium", Reason: p.Origin + " searched for passwords or credentials (" + p.Image + ")", Attack: []string{"T1552.001"}}}
	}
	return nil
}

// --- shells and databases ----------------------------------------------------------------

var (
	rePty       = regexp.MustCompile(`\bpty\.spawn\s*\(|\bpty\.fork\s*\(`)
	reNoHistory = regexp.MustCompile(`\bunset\s+HIST(FILE|SIZE)|\bHISTFILE=(/dev/null|["']{2}|["']?/dev/null|\s|;|$)|\bHIST(FILE)?SIZE=0|\bHISTCONTROL=|\bHISTIGNORE=|\bset \+o history\b|\bhistory -[cdw]+\b`)
	// These never start other programs in normal use.
	quiet = set("redis-server", "valkey-server", "memcached", "mongod", "nginx", "openresty")
	// These can, for backups and replication.
	databases = set("postgres", "mysqld", "mariadbd")
)

func checkShell(p, parent *Proc) (out []Alert) {
	interactive := shells[p.Image] && slices.ContainsFunc(p.command.options, func(a string) bool {
		return a == "--interactive" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "i")
	})
	switch {
	case interactive && shellCommand(p.Args) != "": // one command with the settings of a person, as editors and version managers do
		out = append(out, Alert{Rule: "EDR-027", Severity: "medium", Reason: p.Origin + " ran a command in a shell for a person (" + p.Image + " -i -c)", Attack: []string{"T1059.004"}})
	case interactive:
		out = append(out, Alert{Rule: "EDR-027", Severity: "high", Reason: p.Origin + " started a shell for a person (" + p.Image + " -i)", Attack: []string{"T1059.004"}})
	case p.Service && slices.ContainsFunc(p.Args, rePty.MatchString):
		out = append(out, Alert{Rule: "EDR-027", Severity: "high", Reason: p.Origin + " opened a terminal for a person (" + p.Image + ", pty)", Attack: []string{"T1059.006", "T1059.004"}})
	}
	if shells[p.Image] && reNoHistory.MatchString(shellCommand(p.Args)) {
		out = append(out, Alert{Rule: "EDR-017", Severity: "medium", Reason: p.Origin + " started a shell that keeps no command history", Attack: []string{"T1690", "T1070.003"}})
	}
	if parent != nil && p.Image != parent.Image {
		name := parent.Image
		if used := path.Base(parent.startedAs()); !quiet[name] && !databases[name] && (quiet[used] || databases[used]) { // something else that is called "mysqld"
			name = used
		}
		switch {
		case quiet[name]:
			out = append(out, Alert{Rule: "EDR-026", Severity: "high", Reason: name + " started another program (" + p.Image + ")", Attack: []string{"T1190"}})
		case databases[name] && shellCommand(p.Args) == "locale -a": // PostgreSQL, when it sets up its files
		case databases[name]:
			out = append(out, Alert{Rule: "EDR-026", Severity: "medium", Reason: name + " started another program (" + p.Image + ")", Attack: []string{"T1190"}})
		}
	}
	return out
}

// --- looking around ----------------------------------------------------------------------

// Commands that show something about the machine. One alone means little.
var lookAround = set("whoami", "id", "groups", "hostname", "uname", "ifconfig", "ip", "route", "netstat", "ss", "arp", "ps", "pstree", "w", "w.procps", "who", "users", "last", "lastlog",
	"getent", "lsblk", "lscpu", "lspci", "lsusb", "lsmod", "dmidecode", "mount", "df", "free", "uptime", "printenv", "lsof", "dmesg", "systemd-detect-virt", "hostnamectl",
	"locale", "nmcli", "findmnt", "finger", "arch", "nproc", "vmstat")

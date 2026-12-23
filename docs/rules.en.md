# Detection rules

[中文](rules.md) | [Back to the README](../README.en.md)

mini-edr has two sets of rules: 29 behaviour rules of its own (EDR-001 to EDR-029) and 131 rules from SigmaHQ. This page describes the first set: what each rule looks for and why, which normal programs do the same, and what to check.

## Terms

| Term | Meaning |
|---|---|
| Service | A process that serves others or runs their code: node, java, php, python, ruby, nginx, Apache, PostgreSQL, Redis and others. `-services` adds names |
| Child of a service | Anything that a service started, however many programs are in between |
| Through a shell | The service started a shell, and the shell started the program |
| Installation | npm, pip, composer and others while they install packages, and whatever they start. Writing and running programs is their job. Rules 005, 007, 013, 018 and 028 therefore do not apply, 006 ignores the files they wrote, 004 keeps only login files and scheduled jobs, and 021 to 027 keep only high alerts. The other rules apply as usual, because malicious packages read credentials (012), create links (029) or download programs (008). Normal install scripts that download something can raise 008 too. If a service starts an installation, EDR-022 reports it (low). A package manager that a service wrote or changed is no longer treated as one |

Tools that manage systems (Ansible, Puppet, Chef, cloud-init, dnf and others) do not count as services.

The rules look at services and their children only, with three exceptions: EDR-006 (running a file that a service wrote), EDR-009 (IP lists) and the kernel settings in EDR-016 apply to every process in a container. Shell commands that an administrator runs with `docker exec`, and start scripts written for a shell, therefore usually trigger nothing.

Programs are recognised by the real name of their file, not by the name used to start them: `/bin/sh` started through a link `/tmp/x` is still a shell. Installations are recognised by the script or module that really runs, so `python3 -c 'code' npm install` is none.

Services are recognised by program name: a command or script run with python, node, perl or php counts as a service itself. The [Sigma rules](#sigma-rules) apply to every process.

## Severity

| Severity | Meaning |
|---|---|
| high | Hardly ever happens while a service works normally. Look at it now |
| medium | Common in attacks, but some normal programs do it too. Once checked, it can go on the [list of exceptions](../exceptions.example.yaml) |
| low | A clue that completes the story of other alerts |

## Overview

| Rule | Severity | What it looks for | ATT&CK |
|---|---|---|---|
| **Execution** | | | |
| [EDR-001](#edr-001) | low | A service starts a shell | T1059.004 |
| [EDR-002](#edr-002) | medium | A service starts a shell whose command line has a command substitution | T1059.004, T1190 |
| [EDR-006](#edr-006) | high / medium / low | A file written by a service is run, or a system program that a service gave another name | T1105, T1036.003 |
| [EDR-013](#edr-013) | high / medium | A service starts a program with an option that runs other code | T1059 |
| [EDR-015](#edr-015) | high / medium / low | A service starts a program that has no file on disk, or in a way that hides which one it is | T1620, T1036 |
| [EDR-026](#edr-026) | high / medium | A database or web server starts another program | T1190 |
| [EDR-027](#edr-027) | high / medium | A service opens an interactive shell or a terminal | T1059.004, T1059.006 |
| [EDR-011](#edr-011) | medium / high | A service crashes | T1190, T1499.004 |
| **Discovery** | | | |
| [EDR-003](#edr-003) | high / medium / low | A service runs a discovery command | T1033, T1082, T1016, T1049 |
| [EDR-028](#edr-028) | medium | Many different discovery commands within a minute | T1082 |
| [EDR-021](#edr-021) | high / medium / low | A service starts a tool that intruders use | T1046, T1095, T1572, T1110 and others |
| **Files** | | | |
| [EDR-004](#edr-004) | high / medium / low | A service writes to system files, login files or settings | T1053.003, T1098.004, T1543.002 and others |
| [EDR-005](#edr-005) | medium / low | A service writes a program file | T1505.003 |
| [EDR-007](#edr-007) | low | A service creates a file in a temporary folder | — |
| [EDR-010](#edr-010) | high | An upload to PHP is stored under a name that can be run | T1505.003, T1190 |
| [EDR-029](#edr-029) | medium | A service creates a symbolic link to a sensitive place | T1552.001 |
| **Credentials** | | | |
| [EDR-012](#edr-012) | high / medium | A service reads a file with credentials | T1003.008, T1552, T1528 |
| [EDR-023](#edr-023) | medium | A service searches for keys, passwords or setuid programs | T1552.001, T1552.004, T1548.001 |
| **Connections** | | | |
| [EDR-008](#edr-008) | high / medium | A shell started by a service, or its child, opens a connection | T1059.004, T1105 |
| [EDR-009](#edr-009) | from the list | A connection to an address on a threat list | T1071 |
| [EDR-014](#edr-014) | high / medium | A service connects to an internal address it should not touch | T1552.005, T1190 |
| [EDR-020](#edr-020) | medium | A service opens a socket that can record packets | T1040 |
| **Privileges and container escape** | | | |
| [EDR-016](#edr-016) | high / medium | Kernel settings or process memory that can be used to escape from a container | T1611, T1055.009 |
| [EDR-018](#edr-018) | high | A service makes a program setuid or setgid | T1548.001 |
| [EDR-019](#edr-019) | high / medium | A service accesses the memory of another process | T1055.008 |
| **Defence impairment and damage** | | | |
| [EDR-017](#edr-017) | high / medium | A service removes logs or command histories | T1070.003, T1685.006, T1690 |
| [EDR-022](#edr-022) | high / medium / low | A service does the work of an administrator | T1136.001, T1053.003, T1543.002, T1486 and others |
| [EDR-024](#edr-024) | high / medium | A service switches off protection or the firewall | T1685, T1686 |
| [EDR-025](#edr-025) | high | A service starts a crypto miner | T1496.001 |

The ATT&CK technique IDs are those of the 2026 version. Some techniques were renumbered: T1562.001, for example, is now T1685.

## Execution

### EDR-001

**A service starts a shell (low).** The first step of a command injection. Many normal programs do it too, for example `sh -c "which npm"`, so it is only a clue.

Check: is the command in `args` a fixed text in the program?

### EDR-002

**A service starts a shell whose command line contains `$(…)` or backticks (medium).** When user input ends up in a command, a substitution is the usual way to add another one. Arithmetic, `$((…))`, does not count.

Also normal: start and cron commands written in shell.

### EDR-006

**A file written by a service is run.** The file is recognised by inode and path, also after it was renamed.

| Severity | Case |
|---|---|
| high | The file is started directly |
| medium | The file is given to a shell or interpreter, as in `sh /srv/x`. Job schedulers do this too |
| medium | The interpreter was already started, and then the service put the script in place that it reads |
| medium | A service gave a system program that rules look for (a shell, `id`, `curl`, `nc` and others) another name, or started it by that name, as when `/tmp/x` leads to `/bin/sh`; or it started another system program by the name of a service or shell, as when `/tmp/mysqld` leads to `/usr/bin/sort`. This makes a program look like another one |
| low | Any other system program started by a name that a service gave it; `node .` in a folder whose `package.json` a service wrote |

The last 10,000 files written in each container are remembered, and the last 10,000 new names.

### EDR-013

**A service starts a program with an option that runs other code.** The mark of argument injection: the attacker controls an argument, not the command.

| Program | Options | Severity |
|---|---|---|
| git | `--upload-pack`, `--receive-pack`, `--exec`, `grep -O`, `ext::`, settings such as `core.sshCommand` | high |
| tar | `--checkpoint-action=exec`, `--to-command`, `-I`, `-F` | high |
| ssh, scp, sftp | `ProxyCommand`, `LocalCommand`, `KnownHostsCommand`; `-S` of scp and sftp | high |
| java | `-javaagent`, `-agentpath`, `-XX:OnError` and others | medium |

Harmless values raise no alert, for example `--upload-pack=git-upload-pack`, `-I zstd` or `core.hooksPath=/dev/null`.

Also normal: monitoring agents for Java.

### EDR-015

**A service starts a program that has no file on disk, or in a way that hides which one it is.** This avoids file scanners, and rules that go by name.

| Severity | Case |
|---|---|
| high | The program was created in memory with `memfd_create`, or deleted before it was started |
| medium | A script is run through an open file, as in `bash /proc/self/fd/4`, so nobody can tell whether it is on disk |
| medium | Nobody can tell which program or script really runs: the path has too many links or more than 48 folders, or leads through the folder of another process |
| low | A program is started through the dynamic loader, as in `/lib64/ld-linux-x86-64.so.2 /bin/sh`. `ldd` does this too |

The other rules still see the real program: a shell started through the dynamic loader triggers EDR-001 and the rest as usual.

### EDR-026

**A database or web server starts another program.** They have no need to. SQL injection with features such as `COPY … FROM PROGRAM` looks like this.

| Severity | Programs |
|---|---|
| high | Redis, Valkey, Memcached, MongoDB, nginx, OpenResty |
| medium | PostgreSQL, MySQL, MariaDB; backups and replication start programs too |

### EDR-027

**A service opens an interactive shell (`bash -i`), or a terminal with Python's `pty` (high).** Somebody is typing. Medium if `-c` gives a command as well, because some programs load the settings of a user this way.

### EDR-011

**A service ends with SIGSEGV, SIGABRT, SIGBUS, SIGILL or SIGFPE (medium); three times within a minute for the same service in the same container (high).** Exploits for memory errors often need several attempts.

Also normal: a bug in the program. Worth a look either way.

## Discovery

### EDR-003

**A service runs a discovery command.** Someone who has just gained execution usually asks who and where they are.

| Severity | Case |
|---|---|
| high | `whoami`, `id` without options, `ifconfig`, `netstat`, `ss` or `arp` through a shell |
| medium | The service runs `whoami` or `id` directly, without a shell |
| low | `uname`, `hostname`, `lscpu`, `ip` or `id -u` through a shell; start scripts use these to learn about their surroundings |

### EDR-028

**A service runs five or more different commands that show something about the system within a minute (medium).** One alone means little; many in a short time look like someone finding their way around. Includes `ps`, `mount`, `df`, `lsof`, `last`, `getent` and `dmesg`.

### EDR-021

**A service starts a tool that intruders use.** Recognised by name.

| Severity | Kind | Examples |
|---|---|---|
| high | Password guessing and cracking | hydra, john, hashcat |
| high | Privilege escalation checks, container escape, credential theft | linpeas, pspy, deepce, mimipenguin |
| medium | Scanners | nmap, masscan, nikto, sqlmap |
| medium | Raw connections | nc, socat, telnet; `nc -z`, which only asks whether a port is open, is low |
| medium | Tunnels and anonymity | chisel, frpc, ngrok, tor |
| medium | File transfer and remote commands | scp, sftp, ftp, ssh; not ssh started by git, rsync and the like |
| medium | Packet capture | tcpdump, tshark |

Also normal: CI/CD services that deploy with ssh or scp.

## Files

### EDR-004

**A service writes to system files, login files or settings.**

| Severity | Place |
|---|---|
| high | Scheduled jobs (`/etc/cron*`, `/var/spool/cron`); accounts and privileges (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/pam.d`); what runs at start or login (systemd, `init.d`, `rc.local`, `.bashrc` and others); remote login (`.ssh/authorized_keys`, `.ssh/config`); the dynamic linker (`/etc/ld.so.preload`); system programs and libraries (`/bin`, `/usr/bin`, `/lib` and others) |
| medium | Settings of logs, audit, firewall, package sources and trusted certificates, `/etc/hosts` and others; the package database; regular files in `/dev`; any other new file in `/etc` |
| low | Changes to other existing files in `/etc` |

Renaming a file to such a place, or creating a hard or symbolic link there, counts as well. Installations are exempt only for system programs and settings. If a service installs a system package with apt, dnf, apk or similar, EDR-022 raises one alert instead of one for each file, except for login files and scheduled jobs.

Also normal: services that host Git rewrite their own `authorized_keys`.

### EDR-005

**A service writes a program file (medium).** The name ends in `.php`, `.jsp`, `.aspx`, `.js`, `.py`, `.sh`, `.so` or similar, or is `.htaccess` or `.user.ini`. Typical of web shells. Low in a `.cache` folder, but still medium for files that a web server can run directly, such as `.php` and `.jsp`. A symbolic link with such a name counts too, except for libraries (`.so`). `__pycache__`, which Python writes by itself, is low. `.pth` counts only in `site-packages`, where Python runs what is in it; elsewhere such files are mostly models.

Also normal: caches of template engines, programs that update themselves, front-end builds. A fixed place can be excepted with `path`.

### EDR-007

**A service creates a file in `/tmp`, `/var/tmp` or `/dev/shm` (low).** Only a clue.

### EDR-010

**An upload to PHP is stored under a name that can be run (high).** PHP keeps an upload as `/tmp/phpXXXXXX` until the application renames it. A new name that ends in `.php` or similar means that the check of the upload failed.

If the target is on another file system, such as a volume, PHP copies the file instead, and EDR-005 raises the alert.

### EDR-029

**A service creates a symbolic link to a password file, credentials, a system folder or the Docker socket (medium).** Attacks on archive extraction and file servers use such links to reach files that are out of bounds. A target that is too long to record raises an alert too. If the link itself takes the place of a system or login file, the alert comes from EDR-004.

## Credentials

### EDR-012

**A service reads a file with credentials.**

| Severity | Files |
|---|---|
| high | `/etc/shadow`, `/etc/gshadow` and their backups; `/proc/kcore` |
| medium | `/proc/<pid>/environ`; tokens of Kubernetes service accounts; credentials of AWS and Google Cloud; `.git-credentials`, `.netrc`, `.pgpass`, `.my.cnf`, `.npmrc`, `.pypirc`, `.htpasswd`; private SSH keys, `known_hosts`, `authorized_keys`; command histories such as `.bash_history` |
| medium | `.env` and `wp-config.php`, when another program that the service started reads them |

Account tools such as `su`, `sshd` and `passwd`, and programs that read their own credentials (ssh its keys, git its `.git-credentials`, nginx its `.htpasswd`), raise no alert.

Secret files that an application defines itself are not on the list, because their names say nothing.

### EDR-023

**A service searches for private keys, passwords, cloud credentials or setuid programs with `find`, `grep -r` or similar (medium).**

## Connections

### EDR-008

**A shell started by a service opens a connection (high), or a program that a service started through a shell does (medium).** The first is typical of reverse shells, the second of download tools. Loopback addresses do not count; addresses in the internal network do.

### EDR-009

**A connection to an address on a threat list.** The severity comes from the list; the alert names the list and the day it was downloaded. Needs `intel/update.py`.

### EDR-014

**A service connects to an internal address it should not touch.** The mark of server-side request forgery (SSRF).

| Severity | Case |
|---|---|
| high | An internal address written as IPv6, for example `64:ff9b::a9fe:a9fe`, a common way around checks |
| medium | The metadata service of a cloud, for example `169.254.169.254`; cloud SDKs connect to it too |

### EDR-020

**A service opens a packet socket or a raw socket (medium).** It can record or forge packets. `ping`, `traceroute`, DHCP clients and ICMP do not count.

## Privileges and container escape

### EDR-016

**Kernel settings or process memory that can be used to escape from a container.**

| Severity | Case |
|---|---|
| high | Any process in a container opens `core_pattern`, `modprobe`, `hotplug`, `uevent_helper` or the `release_agent` of a cgroup for writing. The kernel runs the program named there on the host |
| high | Any process in a container opens `/proc/sysrq-trigger` for writing, which can stop the host |
| medium | A service opens `/proc/<pid>/mem` for writing |

In an ordinary container the files of the first two rows are read-only: opening them fails and there is no alert. A high alert means that the container has too many privileges. `/proc/<pid>/mem` is different: a process can write to its own memory in any container, which is a common way to inject code, so check which program opened it.

### EDR-018

**A service makes a program setuid, or setgid and executable (high).** From then on any user can run it with the privileges of its owner. Installations do not count.

### EDR-019

**A service gains access to the memory of another process (high).** With `ptrace`, or by reading its `/proc/<pid>/mem`. Medium for debuggers such as gdb, strace and py-spy.

## Defence impairment and damage

### EDR-017

**A service removes records.**

| Severity | Case |
|---|---|
| high | It deletes, empties or renames a command history such as `.bash_history`, or a system log in `/var/log` such as `auth.log`, `syslog`, `audit.log` or `wtmp` |
| medium | A program started by the service deletes or empties the access log of a web server; the service starts a shell that keeps no history (`unset HISTFILE` and others) |

### EDR-022

**A service does the work of an administrator.** Web sites and databases have no reason to.

| Severity | Examples |
|---|---|
| high | Loading kernel modules, `nsenter`, shutting down, formatting a disk, deleting system folders |
| medium | Adding or changing accounts, scheduled jobs or system services; installing system packages; mounting; using `docker` or `kubectl`; `chattr`, `setcap`; encrypting files with a password (`gpg -c`, `openssl enc`, `zip -P`); destroying files with `shred` |
| low | Asking for the installed system packages; changing the time of a file with `touch`; starting npm, pip, composer or others to install packages or run commands (`npm start`, `npx`, `bundle exec`), or creating a Python venv |

Also normal: backups encrypted with a password; services that manage containers (Portainer, CI runners).

### EDR-024

**A service stops audit, anti-virus, logging or another protection, switches off SELinux or AppArmor, or removes firewall rules (high); adds firewall rules (medium).**

### EDR-025

**A service starts a crypto miner (high).** Recognised by name, or by the mining protocol (`stratum+tcp`) or algorithm in its arguments, so a new name does not help.

## Sigma rules

The rules below `rules/linux` of [SigmaHQ](https://github.com/SigmaHQ/sigma), unmodified. The version is in [`sigma/COMMIT`](../sigma/COMMIT).

| Category | Included | Used | Why not used |
|---|---:|---:|---|
| `process_creation` | 123 | 121 | 2 need `LogonId` |
| `file_event` | 8 | 8 | |
| `network_connection` | 5 | 2 | 3 need the domain name |

- Rules that need a missing field are not used, to avoid wrong results. The `ready` record lists them.
- `User` is only known for root; for others it is the UID.
- Sigma rules are written for whole machines, so the start scripts of containers and the work of administrators match them too. **A medium Sigma alert therefore becomes low for start scripts, for what an administrator runs by hand, and for installations.** Other levels stay.
- "Suspicious Web Server Child Process" and "Suspicious Java Children Processes": if the child is a shell, low for a single command, and medium if the command has characters that can join commands, such as `;`, `|` or `$`. Both rules look for common words, and services run such commands every day.
- As their licence requires, alerts name the author of the rule (`rule_author`) and link to it (`rule_url`). Keep both when you pass alerts on.

## Repetitions and exceptions

- The same alert is written at most once a minute; `repeated` in `stats` counts the ones left out. A different severity, or a different file for medium and above, is not a repetition. There are two exceptions: EDR-005 goes by folder and extension, so several program files of one kind that a process writes to the same folder within a minute raise one alert, and EDR-012 treats all files below `/proc` as one.
- At most 100 alerts per minute are written for the same container, rule, severity and technique. `rate_limited` counts the rest. An attacker cannot bury the log under alerts.
- Known false positives go on a list of exceptions, loaded with `-exceptions`; the format is in [exceptions.example.yaml](../exceptions.example.yaml). `suppressed` counts them.

<p align="center">
  <img src="docs/project-mark.svg" width="72" height="72" alt="mini-edr logo">
</p>

<h1 align="center">mini-edr</h1>

<p align="center">
  Runtime threat detection and response for Linux containers
</p>

<p align="center">
  <a href="README.md">繁體中文</a> · <strong>English</strong>
</p>

<p align="center">
  <a href="https://github.com/and910805/mini-edr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/and910805/mini-edr/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/and910805/mini-edr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/and910805/mini-edr"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="docs/rules.en.md">Rules</a> ·
  <a href="docs/respond.en.md">Response</a> ·
  <a href="docs/update.en.md">Updates</a> ·
  <a href="ATTACK-TESTS.en.md">Tests</a>
</p>

mini-edr uses eBPF to observe process starts, file writes and outbound connections. Trace a JSON alert back to the service that started the process, or pause a suspicious process while you decide whether to release or stop it.

<p align="center">
  <img src="docs/alerts.svg" width="880" alt="Alerts of a real attack: a code injection runs a discovery command, reads the password file, writes a program file, starts a dropped program and connects to a cloud metadata service">
</p>

<p align="center">
  <sub>Recorded output: an attacker uses CVE-2026-134814 to run code inside a Node.js service, asks who it runs as, reads <code>/etc/shadow</code>, writes a program file, starts a dropped program and connects to a cloud metadata service. Every step raises an alert.</sub>
</p>

| Detection rules | Attacks detected | False positives | Memory | Image |
|:---:|:---:|:---:|:---:|:---:|
| **160** | **74%**<br><sub>of 175 held-out Atomic Red Team tests</sub> | **15%**<br><sub>3 of 20 held-out benign programs triggered alerts, none high severity</sub> | **29 MiB** | **4.5 MB**<br><sub>11 MB unpacked</sub> |

**Reading the benchmark.** The detection and false-positive rates come from a v0.1.0 benchmark on one machine. A partial retest followed in v0.3.0. Results may vary across versions and workloads. Events can be lost under heavy load.

[View the console](docs/console-en.jpg) · [Read the alert fields](docs/events.en.md) · [See what was tested](#detection) · [Known limits](#known-limits)

## What it is

A vulnerability scanner tells you which package has a problem. Until it is patched, or while nobody knows about it yet, another question matters more: **is somebody using it right now?**

An attacker who can run code usually leaves traces in the operating system: a shell starts, a backdoor is written, credentials are read, a connection goes out. mini-edr watches this in the Linux kernel, works out which service did what and by which way, compares it with its rules, and writes alerts that go straight into a log system.

| Made for | Not made for |
|---|---|
| Teams that run web sites, APIs and databases in Docker and want to know what happens inside | Blocking an action before it happens: mini-edr pauses programs after an alert, and does not undo what was already done |
| Places that need a small sensor and already have a log system that takes JSON | Managing many machines from one console |
| Security research, teaching, and labs for vulnerabilities | Windows or macOS endpoints |

## What it looks like

**In a terminal**: see above. [`docs/alerts.jq`](docs/alerts.jq) turns alerts into readable text and removes control characters that an attacker may have put in.

**As JSON**: one line per alert, ready for Elasticsearch, Splunk, Loki and others. This is part of the EDR-003 alert in the picture, with line breaks added for reading:

```json
{
  "type": "alert",
  "time": "2026-12-22T19:47:10.977422Z",
  "rule": "EDR-003",
  "severity": "high",
  "reason": "node ran the discovery command id through a shell",
  "attack": ["T1033"],
  "container": "e2399a9e54b8",
  "chain": "sh > node > sh > id",
  "exe": "/usr/bin/id",
  "args": ["id"],
  "parent_args": ["/bin/sh", "-c", "id"]
}
```

One alert answers four questions:

| Question | Field |
|---|---|
| Which container? | `container` |
| Which service let them in? | `chain`: in `sh > node > sh > id` the start script started node, and node ran `id` through a shell |
| What was run? | `args` and `parent_args` |
| Which technique is it? | `rule`, `severity` and `attack` (MITRE ATT&CK) |

All fields are described in the [output format](docs/events.en.md).

**In the console (optional)**: the suspicious program is paused when the alert appears, and you decide. Here a service ran `whoami` through a shell. The service itself is still running.

<p align="center">
  <img src="docs/console-en.jpg" width="880" alt="The console: a paused program waits for a decision; it can be released, marked as a false alarm or ended">
</p>

## Features

| Feature | |
|---|---|
| **Who started what** | Follows every process back to the service it came from, through any number of wrappers, after `exec`, and under a new name |
| **Built around services** | An administrator who runs `id` is not the same as a web site that does. The behaviour rules only look at services and what they start, which keeps false positives down |
| **29 behaviour rules** | Written for intrusions into containers, each with [an explanation, normal causes and ATT&CK technique IDs](docs/rules.en.md) |
| **131 Sigma rules** | Community rules from [SigmaHQ](https://github.com/SigmaHQ/sigma), unmodified. Alerts name the author and the source |
| **IP lists (optional)** | Spamhaus DROP, Feodo Tracker, IPsum, or your own |
| **Pause and release (optional)** | Pauses the suspicious program that a service started, while the service goes on. You release or end it, and a released program goes on where it was. See [response and notifications](docs/respond.en.md) |
| **Notifications (optional)** | Alerts go to Slack, Discord, Telegram or any address that takes JSON, without command lines |
| **False alarms are remembered (optional)** | Once you say so, the same alert does not come again and nothing is paused for it. You can take it back at any time |
| **Updates with proof** | The console tells you about a new version. Before it is installed, its image must be proven to come from the public source code, and the old version returns if the new one does not start. See [updates](docs/update.en.md) |
| **Exceptions** | Known false positives and the reason, in YAML, limited to a chain, command, path or address |
| **No floods** | The same alert is written at most once a minute, and bursts of alerts are rate-limited, so an attacker cannot bury the log |
| **Watches itself** | Reports the number of events and of lost events every minute. Events that could not be checked are counted, not hidden |
| **All events (optional)** | Besides alerts, every program start, file and connection for an investigation later |

## Detection

### What it covers

| Stage of an attack (ATT&CK) | What is detected | Rules |
|---|---|---|
| Initial access | Command injection, uploads that can be run, crashing services, databases and web servers that start programs | 002, 010, 011, 026 |
| Execution | Shells, argument injection, programs that exist only in memory, interactive shells, dropped files | 001, 006, 013, 015, 027 |
| Persistence | Web shells, scheduled jobs, SSH keys, system services, accounts | 004, 005, 022 |
| Privilege escalation, container escape | setuid, access to the memory of other processes, kernel settings that run programs on the host | 016, 018, 019 |
| Defence impairment | Deleted logs and command histories, stopped protection, disabled firewall | 017, 024 |
| Credential access | Password file, SSH keys, cloud and Kubernetes credentials; searches for passwords | 012, 023, 029 |
| Discovery | User, system and network enumeration; scanners | 003, 021, 028 |
| Command and control | Reverse shells, tunnels, cloud metadata (SSRF), malicious addresses, packet capture | 008, 009, 014, 020, 021 |
| Impact | Crypto miners, encrypted or destroyed files, deleted system folders | 022, 025 |

The 131 Sigma rules add to all of these.

### Attack tools, and a comparison of products

Two public tools carry out attacks, [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) and the [Falco event-generator](https://github.com/falcosecurity/event-generator). mini-edr and two well-known open source products **watch the same containers at the same time**:

<p align="center">
  <picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/results-en-dark.svg">
  <img alt="Detected attacks, false positives, CPU time and memory of mini-edr, Falco and Tracee" src="docs/results-en-light.svg">
  </picture>
</p>

| Product | Atomic, held out (175) | Atomic, development (162) | event-generator, development (58) | False positives, unseen (20) | False positives, development (21) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **mini-edr** | **74%** | **84%** | 62% | 15% | **0%** |
| Falco, all rules | 55% | 61% | **91%** | 75% | 76% |
| Falco, default rules | 15% | 11% | 29% | **10%** | 19% |
| Tracee | 7% | 4% | 12% | **10%** | 10% |

Share of tests with an alert of medium or high severity. For false positives, lower is better.

**The content of the held-out tests and the unseen programs was not looked at while the rules were written, so these columns say the most.** The best result of each column is bold. "Falco, default rules" is Falco as installed. "Falco, all rules" adds its incubating and sandbox rules and switches on the 14 rules that Falco leaves off, to show the most it can find.

**When you read the numbers:**

- **Rules that harmless commands also trigger do not count.** Every Atomic test begins with a web server that starts a shell. All three products have rules that report this, but a harmless command triggers them too. The numbers show what each product reports beyond that shell. With all rules counted, Falco and Tracee reach 100% and mini-edr 88%.
- **For entirely new techniques the gap is smaller.** Many held-out tests resemble a development test. For techniques that the development half does not have at all (19 tests), mini-edr finds 47% and Falco with all rules 42%.
- **At high severity alone, Falco with all rules finds more** (51%, mini-edr 37%). It also raises high false positives for 10 of the 20 unseen programs, mini-edr for none.
- A program that stands for a web service starts all attacks. **mini-edr only judges what services start.** If the same commands come from `docker exec` or ssh, there are far fewer alerts, while Falco and Tracee watch every program.
- The event-generator is Falco's own test tool, and Falco with all rules leads there. The rules of mini-edr were written with the three development columns in view.
- The author measured v0.1.0 once on one computer, with all three products watching at the same time. The rules changed in v0.3.0, so mini-edr was measured again with the same tests: it finds as many of both Atomic halves and of the event-generator as before, and 18 of the 41 normal programs, those that were measured again, raise the same false positives. Falco and Tracee were not measured again. You can [repeat it](ATTACK-TESTS.en.md#repeat-it). No commercial EDR was measured, so nothing is claimed about them.

Method, results per test (for the held-out half only the totals) and further limits: [attack tests](ATTACK-TESTS.en.md).

### Real vulnerabilities

Measured with the 70 labs for CVEs of 2026 in [cve-repro-2026](https://github.com/and910805/cve-repro-2026). The vulnerable and the patched version get the same attack, and only the difference counts (measured with v0.1.0, not again since):

| Difference caused by the vulnerability | 56 labs in view while writing rules | 14 held-out labs |
|---|---:|---:|
| High alert | 8 | 1 |
| Medium or low alert only | 8 | 3 |
| Events, but no alert | 4 | — |
| No visible difference | 36 | — |
| No alert, total | 40 | 10 |

**About three in ten vulnerabilities raise an alert.** Some high alerts come from the command that the PoC runs, such as `id`; with another command there may only be an alert of lower severity.

What stays invisible is mostly unauthorised reading, broken cryptography and exhausted resources. For the operating system these attacks look like normal requests, which is a limit that all runtime detection shares. The [coverage report](COVERAGE.en.md) has the result and the reason for each one.

## Performance

|  | **mini-edr** | Falco, all rules | Falco, default rules | Tracee |
| :--- | ---: | ---: | ---: | ---: |
| Start of a program (345 µs without a sensor) | +26 µs | +20 µs | **+19 µs** | +115 µs |
| Open a file for writing (4.2 µs without a sensor) | **+1.3 µs** | +1.7 µs | +1.4 µs | +29.6 µs |
| Open a file for reading (3.8 µs without a sensor) | **+0.5 µs** | +1.8 µs | +1.5 µs | +29.5 µs |
| CPU time of the sensor | **0.35 s** | 2.54 s | 0.38 s | 6.91 s |
| Memory (with eBPF) | **29 MiB** | 106 MiB | 101 MiB | 131 MiB |

The same load for all: 4,000 program starts, 20,000 files opened for writing and 100,000 for reading; median of 7 rounds in random order. The best result is bold. mini-edr runs with its default settings; when it writes all events, a program start costs +37 µs instead of +26 µs, and the CPU time is 0.54 s. Under this load mini-edr and Falco with default rules lost no events, Falco with all rules reported losses 7 times in the 7 rounds, and the output of Tracee does not tell. Falco's memory depends on the number of CPUs (by default one buffer for every 2), so it is lower on smaller machines.

In everyday terms: a service that opens 1,000 files a second spends about 0.5 ms more each second if it reads them, and 1.3 ms if it writes them. The numbers come from one computer (Docker Desktop, 16 CPUs). `python3 test/bench.py 7 --compare` measures yours. The table was measured with v0.1.0. Later versions were not measured together with the other products, only in turn with the version before, for 7 rounds. v0.3.0 and v0.2.0 need 0.40 and 0.38 s of CPU time, 29.6 and 28.4 MiB of memory, and +30 and +25 µs for each program start, which is less than the variation between rounds. With pausing switched on, the CPU time is 0.41 s. So take the CPU time as about the same as that of Falco with default rules, not as lower.

### Why it costs little

- **Filtered in the kernel.** The eBPF programs decide there whether an event matters. What does not, such as reading an ordinary file, never reaches user space. This is the main reason for the low cost.
- **Cached and limited.** Sigma rules are not checked again for a program start seen before. A container that floods the sensor is limited and does not affect others.
- **One binary.** Written in Go, with nothing else to install. Rules and eBPF programs are inside the 11 MB file. The image has no operating system and no shell, so it starts fast and there is little to update.

## Architecture

<p align="center">
  <picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-en-dark.svg">
  <img alt="Architecture of mini-edr: system calls of the containers enter the Linux kernel, eBPF filters them, a ring buffer carries them to mini-edr, which rebuilds the process tree, applies the rules, removes repetitions and writes JSON alerts" src="docs/architecture-en-light.svg">
  </picture>
</p>

<p align="center"><sub>Orange is an example: a web service runs <code>id</code> through a shell. The number of lines is only an illustration. By default only alerts are written, and events that match no rule are dropped after the check.</sub></p>

### Where it watches

| Kind | Hooks in the kernel | For |
|---|---|---|
| Processes | `sched_process_fork`, `sched_process_exec`, `sched_process_exit` | the process tree, command lines, crashes |
| Files | `security_file_open`, `security_path_rename`, `security_path_link`, `security_path_symlink`, `security_path_unlink`, `security_path_truncate`, `security_file_truncate`, `security_path_chmod` | writing, renaming, linking, deleted or emptied logs, setuid, credential files |
| Network | `security_socket_connect`, `__inet_stream_connect`, `security_socket_create` | outgoing connections (also TCP Fast Open), sockets that capture packets |
| Process memory | `security_ptrace_access_check` | reading and writing the memory of other processes |

File and network events come from the security checks of the kernel (LSM hooks; for TCP Fast Open from `__inet_stream_connect`), not from the entry of system calls. There the kernel has already read the path or address, so an attacker cannot exchange it after the check. Files and connections opened with io_uring are seen as well.

### Design

- **CO-RE.** The same eBPF object file works on Linux 4.18 (RHEL 8) to 6.18, on x86-64 and ARM64. Nothing is compiled on the host, and no kernel headers are needed. At start it looks at what the kernel offers: fentry, which costs less, or kprobes where fentry is missing.
- **Process events first.** A quarter of the buffer is kept for them, so a flood of file writes cannot hide a program start.
- **Least privilege.** Detection needs only the capabilities `BPF` and `PERFMON`, and pausing also `KILL`; no `--privileged`, no Docker socket, a read-only file system and no network. It shares the PID namespace of the host, to list the processes that are already running, and the UTS namespace, for the host name. The console is another container without any rights; a socket is all that they share.
- **Input is not trusted.** Attackers can choose command lines, paths and program names. Their length is limited, JSON escapes them in the output, and memory-safe Go parses them, which avoids buffer overflows in a sensor with high privileges.

## Quick start

| Needed | How to check |
|---|---|
| Linux 5.8 or newer, or 4.18.0-553 of the RHEL 8.10 family | `uname -r` |
| Type information in the kernel (BTF) | the file `/sys/kernel/btf/vmlinux` exists |
| x86-64 or ARM64 | `uname -m` |
| Docker 23.0 or newer, with Compose | `docker version`; for older ones see [supported systems](#supported-systems) |

Both cgroup v1 and v2 work, with one exception: containers of rootless Podman get no cgroup of their own with v1 and cannot be recognised. Use cgroup v2, Podman as root, or `-host` there. [Supported systems](#supported-systems) lists what was tested.

```sh
git clone https://github.com/and910805/mini-edr
cd mini-edr
./update.sh                   # downloads the newest release, checks its origin and starts it
docker logs mini-edr          # "type":"ready" means that it is watching
```

This needs `git` and `curl`. To build from source instead, use `docker compose up -d --build`.

Check that it detects something. A Python service runs `id` through a shell:

```sh
docker run --rm python:3.13-alpine python3 -c "import os; os.system('id; true')"
docker logs mini-edr | grep EDR-003
```

Follow alerts in readable form (needs [jq](https://jqlang.org)):

```sh
docker logs -f mini-edr | jq -rf docs/alerts.jq
```

Without Docker, download the program from [Releases](https://github.com/and910805/mini-edr/releases) and run `./mini-edr -alerts-only` as root (without the option it writes all events). It still watches containers only; those of Docker and Podman are recognised.

### Updates

```sh
./update.sh             # installs the newest version; --check only asks
```

The script first checks that the release workflow of this project built the image. If the new version does not start, it puts the old one back. Your changes to `compose.yaml` stay, but earlier alerts in `docker logs` are deleted with the old container, so save them first. mini-edr never installs a new version by itself, but the console tells you about it: see [updates](docs/update.en.md).

### Pausing and notifications

```sh
docker compose -f compose.yaml -f compose.respond.yaml up -d
docker compose -f compose.yaml -f compose.respond.yaml logs console   # shows the address of the console
```

By default, alerts of severity high and above pause the suspicious program that the service started. [Response and notifications](docs/respond.en.md) explains how to get messages, what is paused, and the limits. Watch the alerts for a while and except the known false positives before you switch this on.

## Supported systems

Tested with the original kernels of the distributions, in virtual machines. On each kernel, 30 attacks must all raise the expected alerts. A service that was already running before the sensor, and `-host` without any container, must be recognised too, and pausing, releasing and ending programs must work. There is no Docker in the virtual machines: cgroups with the same names stand for containers.

| Distribution | Kernel | x86-64 | ARM64 |
|---|---|:---:|:---:|
| Rocky Linux 8.10 (same sources as RHEL 8.10 and AlmaLinux 8.10) | 4.18 | passed (cgroup v1, v2, hybrid) | not tested |
| Debian 11 | 5.10 | passed (cgroup v1, v2) | passed ¹ |
| Rocky Linux 9 (same sources as RHEL 9 and AlmaLinux 9) | 5.14 | passed (cgroup v1, v2) | passed |
| Ubuntu 22.04 | 5.15 | passed (cgroup v1, v2, hybrid) | passed ² |
| Debian 12 | 6.1 | passed | passed ¹ |
| openSUSE Leap 15.6 | 6.4 | passed (cgroup v1, v2) | not tested |
| Ubuntu 24.04 | 6.8 | passed | not tested |
| Debian 13 | 6.12 | passed | passed |

Other distributions with Linux 5.8 or newer and BTF should work as well, but were not tested. `python3 test/kernels.py` repeats this table and needs only Docker and Python 3.

**Docker before 23.0**, which includes the 20.10 that comes with Debian 11 and 12, allows eBPF only in containers with `SYS_ADMIN`. Upgrade Docker, or add `SYS_ADMIN` to `cap_add` in `compose.yaml`.

¹ On ARM64 before Linux 6.4, Debian also asks for `SYS_ADMIN`: add it to `cap_add` in `compose.yaml`, or set `kernel.perf_event_paranoid=2` on the host.

² Tested with 5.15.0-217. Kernels before 5.15.0-170 need the same as ¹ (according to the changelog of Ubuntu, not tested).

**Not supported**: systems whose kernel is too old or has no BTF, such as RHEL 7, CentOS 7, RHEL 8.0 to 8.2, and Ubuntu 20.04 with its original 5.4 kernel (its HWE kernel 5.15 meets the requirements but was not tested). 32-bit systems are not supported either. RHEL 8.3 to 8.9 were not tested; update to 8.10.

## Settings

Add options to `command` in [`compose.yaml`](compose.yaml), then apply them with `docker compose up -d`:

| Option | |
|---|---|
| `-alerts-only` | Write alerts only. Without it, all events are written |
| `-services name,name` | Treat more programs as services, such as your own server in Go or Rust. **Without this, the behaviour rules do not apply to it** |
| `-exceptions file` | Known false positives, see below |
| `-intel folder` | Where the IP lists are; `/intel` by default |
| `-host` | Also watch programs outside containers (experimental) |
| `-state`, `-hold`, `-hold-level`, `-state-group` | Pause suspicious programs, see [response and notifications](docs/respond.en.md#options) |

**Exceptions**: copy [exceptions.example.yaml](exceptions.example.yaml) to `exceptions.yaml`, edit it, make it readable for all users (`chmod 644 exceptions.yaml`) and mount it into the container:

```yaml
    command: [-alerts-only, -exceptions, /exceptions.yaml]
    volumes: ["./intel:/intel:ro", "./exceptions.yaml:/exceptions.yaml:ro"]
```

**IP lists**: `python3 intel/update.py` downloads them, and the sensor uses them within about 15 seconds. Their providers set the terms of use; check them before commercial use. The lists are not part of this project.

**Log systems**: alerts go to standard output, where the usual collectors for container logs (Fluent Bit, Vector, Grafana Alloy and others) pick them up. Set up a notification for three cases: no `stats` for more than two minutes, a rising `lost`, and a repeated `ready`.

**Stop and remove**: `docker compose down`. The sensor changes nothing on the host or in other containers. If you use pausing, run `docker exec mini-edr /mini-edr ctl release all` first; paused programs stay paused otherwise.

## Known limits

| | |
|---|---|
| Responds, does not prevent | An alert is written after the fact, and a program is paused after that. What was already done is not undone, and a program that ends quickly cannot be paused in time |
| Built around services | Programs that were not started by a known service trigger only the Sigma rules, the IP lists, the container escape rule, and the rule for files that a service wrote. Add your own servers with `-services` |
| Needs some tuning | Services that generate program files while they run (some content management systems and developer tools) raise medium alerts and need an exception |
| Attacks inside the application | SQL injection that reads data, missing authorisation and others that do nothing in the operating system are not seen |
| UDP without a connection | Only `connect()` and TCP Fast Open are recorded. UDP packets sent directly with `sendto()` or `sendmsg()`, such as some DNS queries and UDP tunnels, are not seen |
| Credential files are recognised by name | Secret files with names chosen by your application are not covered |
| Command lines may contain passwords | They are not masked. Limit who can read the log |
| Programs already running at the start | Only their name and command line are known, not the full path |
| Lost events | Extreme numbers of events can lead to losses. In the test with 70 vulnerable applications, 27,145 file events were lost while GitLab started (of about 880,000 in total), and none for the others. If `process` appears in `lost_by_kind`, the process tree may be incomplete: find the cause and restart |
| Unusual file operations | Bind mounts that a container makes itself, and paths deeper than 48 levels are not judged correctly. An upload that PHP stores on a volume raises EDR-005 instead of EDR-010 |
| Hidden program names | Symbolic and hard links, renaming, the dynamic loader and open files are recognised, but gaps remain. Tools that attackers bring along and run after `chroot` raise a low alert or none. After more than ten thousand hard links, earlier names are forgotten, and only creating the link raises an alert. Code in a Python environment of their own, or in changed Python cache files (`__pycache__`), raises low to medium alerts. Programs started through the dynamic loader with paths such as `/bin/..` raise a low alert |
| Malicious packages | During an installation most alerts for writing and running program files are off, because installers do that anyway. [Terms](docs/rules.en.md#terms) lists the rules that remain |
| Kubernetes | The container IDs of containerd and CRI-O are recognised, but it has not been tested on Kubernetes, and there is no DaemonSet. Alerts do not name the pod or namespace |
| State of the project | An early version (0.x), maintained by one person, without a promised response time. Try it in a test environment before production, to see false positives and cost |
| Platform | Older kernels and ARM64 were tested in emulated virtual machines, not on ARM64 hardware and not with the Docker of those distributions. The complete test with Docker runs on Docker Desktop (Linux 6.18) and, in CI, on Ubuntu 24.04 |

## Development

```sh
docker compose build                       # with gofmt, go vet and the unit tests
python3 test/e2e.py ../cve-repro-2026      # end-to-end test, about a minute
python3 test/respond.py                    # pausing, notifications and releasing, about two minutes; does not begin while other containers run
python3 test/update.py                     # updating, refusing unknown origins and going back, about two minutes; needs Linux or WSL
python3 test/kernels.py                    # 13 kernels of 8 distributions, about three minutes; the first run downloads 670 MB
```

The end-to-end test attacks a service with a real vulnerability. It covers ways around the rules, floods of events, a full disk and normal programs. CI runs it on a real kernel for every push to main and every pull request, and once a month.

| Document | |
|---|---|
| [Detection rules](docs/rules.en.md) | Conditions, severity and what to check for the 29 behaviour rules |
| [Response and notifications](docs/respond.en.md) | How to pause, release and get messages; limits and security |
| [Updates](docs/update.en.md) | New versions, the check of their origin, notices, and the IP lists |
| [Output format](docs/events.en.md) | The meaning of every JSON field |
| [Attack tests](ATTACK-TESTS.en.md) | The comparison with Falco and Tracee: method, results and limits |
| [Coverage report](COVERAGE.en.md) | Results and gaps for 70 CVEs |
| [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md) | How to change a rule, how to report a vulnerability |

## Licence and credits

The code is under the [MIT licence](LICENSE).

- The rules of [SigmaHQ](https://github.com/SigmaHQ/sigma) are under the [Detection Rule License 1.1](sigma/LICENSE.Detection.Rules.md) and belong to their authors.
- Uses [cilium/ebpf](https://github.com/cilium/ebpf) (MIT), [sigmalite](https://github.com/runreveal/sigmalite) (Apache-2.0), [yaml.v3](https://github.com/yaml/go-yaml) (MIT and Apache-2.0), [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) and the Go standard library (BSD-3-Clause), and headers of [libbpf](https://github.com/libbpf/libbpf) (BSD-2-Clause). The image and the release archive have the full texts in `LICENSES`.
- The tests use Atomic Red Team (MIT) and the Falco event-generator (Apache-2.0). They are downloaded when needed and are not part of this project.

This project is not affiliated with Falco, Tracee, Red Canary or SigmaHQ. All names belong to their respective owners.

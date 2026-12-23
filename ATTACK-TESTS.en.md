# Attack tools and a comparison of products

[中文](ATTACK-TESTS.md)｜**English**

Two public tools carry out the actions of attackers, while mini-edr, [Falco](https://github.com/falcosecurity/falco) and [Tracee](https://github.com/aquasecurity/tracee) **watch the same containers at the same time**. Measured on 2026-12-23 with mini-edr v0.1.0; the [README](README.en.md#attack-tools-and-a-comparison-of-products) says what was measured again for later versions. `test/attack_report.py` writes this page from the raw results.

## Results

Share of tests with an alert of medium or high severity, and their number. Higher is better in the first three columns, lower is better for false positives. The best result of a column is bold. Sorted by the first column.

| Product | Atomic, held out (175) | Atomic, development (162) | event-generator, development (58) | False positives, unseen (20) | False positives, development (21) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| mini-edr | **74% (130)** | **84% (136)** | 62% (36) | 15% (3) | **0% (0)** |
| Falco, all rules | 55% (96) | 61% (99) | **91% (53)** | 75% (15) | 76% (16) |
| Falco, default rules | 15% (27) | 11% (18) | 29% (17) | **10% (2)** | 19% (4) |
| Tracee | 7% (13) | 4% (7) | 12% (7) | **10% (2)** | 10% (2) |

- **The held-out and the unseen column say the most.** The content of these tests and programs was not looked at while the rules were written. The other three columns were in view, which favours mini-edr.
- **At high severity alone, Falco with all rules finds more**: 51% of the held-out tests, mini-edr 37%. It also raises high false positives for 10 of the 20 unseen programs, mini-edr for 0.
- mini-edr raised no false positive of high severity for the 41 normal programs. 3 of the 20 unseen ones got one of medium severity, because the service writes program files while it runs (EDR-005). They need an exception.
- The event-generator is the Falco project's own test tool, written for Falco's rules, so this column favours Falco as well.
- Falco's default rules raise few false positives and find little. With all rules it finds more and raises more of them. That is a choice, not a defect.

### More about the held-out tests

| Product | Technique not in the development half (19) | Command ended with exit code 0 (118) | Alert with the technique ID of the test (175) |
| :--- | ---: | ---: | ---: |
| mini-edr | 47% (9) | 70% (83) | 38% (67) |
| Falco, all rules | 42% (8) | 65% (77) | 10% (17) |
| Falco, default rules | 0% (0) | 19% (23) | 3% (5) |
| Tracee | 11% (2) | 10% (12) | 6% (10) |

The first column has the tests whose technique does not occur in the development half at all, not even with another sub-technique. The last column compares main techniques, for medium and high alerts only. It shows that the classification agrees, not that the detection is better.

### Severity

Held-out tests (175):

| Product | High | Medium | Low | No alert |
| :--- | ---: | ---: | ---: | ---: |
| mini-edr | 65 | 65 | 13 | 32 |
| Falco, all rules | 90 | 6 | 0 | 79 |
| Falco, default rules | 26 | 1 | 0 | 148 |
| Tracee | 5 | 8 | 0 | 162 |

Normal programs (41):

| Product | High | Medium | Low | No alert |
| :--- | ---: | ---: | ---: | ---: |
| mini-edr | 0 | 3 | 26 | 12 |
| Falco, all rules | 21 | 10 | 10 | 0 |
| Falco, default rules | 5 | 1 | 0 | 35 |
| Tracee | 0 | 4 | 0 | 37 |

## Method

| | |
|---|---|
| Attack tools | [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (MIT), all tests for Linux with sh or bash, commit `a0e3f9b`; [Falco event-generator](https://github.com/falcosecurity/event-generator) 0.13.0 (Apache-2.0), all syscall actions |
| Falco | 0.45.2, the official image with the least privileges from its documentation. **Default rules**: the stable rules 5.2.0 in the image. **All rules**: also incubating 6.0.1 and sandbox 6.2.0, with the 14 rules that are switched off by default, and `rule_matching=all` to report every rule that fits. Falco does not ship like this; it shows the most that Falco can find. In the detection tests both come from the same run, and the default column has the alerts of stable rules only. The performance test ran them separately |
| Tracee | 0.24.1, the official image with all its signatures |
| mini-edr | default settings, no exceptions, no IP lists |
| How tests run | Each test runs in a new container without network and without additional rights. A process called `apache2` starts it and stands in for a compromised web service. The rules of all three products know this name |
| What counts | An alert of medium or high severity for that container. For Falco, Notice is medium, and Warning and above are high. For Tracee, severity 2 is medium and 3 is high |
| Control | Harmless commands run the same way: a temporary file, `$(date)` and a script for Atomic, a copied program for the event-generator. **Rules that they trigger do not count as a detection in that column, for any product.** See the list below. For normal programs they still count as false positives |
| Held out | The SHA-256 of the test ID divides the tests into two halves. For one of them only the numbers are looked at |
| Computer | Docker Desktop, WSL2, Linux 6.18, 16 CPU |
| Events lost in the detection tests | mini-edr 0; Falco and Tracee reported none |

## What to know when reading the numbers

1. **Measured by the author**, once for each test, on one computer. You are welcome to repeat it with the commands below.
2. The rules were written with the event-generator, the development half of Atomic Red Team and 21 normal programs in view. Falco and Tracee were not tuned on them, so these three columns favour mini-edr.
3. The halves are divided by test, not by technique. Many held-out tests differ from a development test only in details. Techniques that were never seen are listed under "More about the held-out tests". The totals of this half were looked at a few times during tuning, but never its content. The unseen normal programs were measured once, after the rules were finished.
4. **mini-edr only judges programs that services start.** If the same commands are run with `docker exec`, ssh or a scheduled job, or by a program it does not know, there are far fewer alerts. Falco and Tracee watch every program. This is the main reason why mini-edr raises few false positives, and also its limit. 7 of the 20 unseen normal programs (NATS, Traefik, Mosquitto, Prometheus, InfluxDB, Vault, cargo), for example, are no services that it knows, so its behaviour rules do not look at them. 3 of the other 13 got a false positive.
5. 337 of 423 Atomic tests and 58 of 66 actions of the event-generator could run. Left out are tests with a missing requirement, those that ended with exit code 2, 126 or 127 (wrong usage or program not found), and actions that the event-generator skips in a container. A test that the container refused, or that failed without network, still counts as run. mini-edr mostly looks at commands and so also reports refused actions. Some rules of Falco need a system call that succeeds. The table further up shows the results for commands with exit code 0.
6. False positives are those within about 40 seconds after the first start of each program, without load. This is not a false positive rate for production.
7. **No commercial EDR was measured**, and nothing is claimed about them. They usually have automatic response, central management and analysis in the cloud, which are outside this test.

## Rules that do not count

Every Atomic test begins with a web server that starts a shell. Falco's default rule `Run shell untrusted`, Tracee's `Web server spawned a shell` and EDR-001 and EDR-002 of mini-edr report that, but a harmless command triggers them too, so they do not count. The numbers show what each product reports beyond that shell. With all rules counted, the held-out tests would give: mini-edr 88%, Falco, all rules 100%, Falco, default rules 100%, Tracee 100%.

- mini-edr, event-generator: `EDR-006`, `EDR-007`, `Sigma: Potentially Suspicious Execution From Tmp Folder`
- mini-edr, Atomic Red Team: `EDR-001`, `EDR-002`, `EDR-007`, `Sigma: Execution Of Script Located In Potentially Suspicious Directory`, `Sigma: File Deletion`
- Falco, all rules, event-generator: `Container Drift Detected (chmod)`, `Container Run as Root User`, `Drop and execute new binary in container`, `Launch Sensitive Mount Container`
- Falco, all rules, Atomic Red Team: `Container Run as Root User`, `Launch Sensitive Mount Container`, `Run shell untrusted`, `Web Server Spawned Shell`
- Falco, default rules, event-generator: `Drop and execute new binary in container`
- Falco, default rules, Atomic Red Team: `Run shell untrusted`
- Tracee, event-generator: none
- Tracee, Atomic Red Team: `Web server spawned a shell`

One exception: three actions of the event-generator are about dropping a program. For them the rules triggered by a copied program do count.

## Results in detail

● high   ◐ medium   ○ low   · no alert, but the output of mini-edr has events   empty: nothing

<details><summary>Normal programs (41)</summary>

| Program | mini-edr | Falco, all rules | Falco, default rules | Tracee |
| :--- | ---: | ---: | ---: | ---: |
| MySQL, first start (unseen) | ○ | ● |  |  |
| Valkey (unseen) | ○ | ○ |  |  |
| NATS (unseen) | · | ○ |  |  |
| Traefik (unseen) | · | ○ |  |  |
| Mosquitto (unseen) | ○ | ◐ |  |  |
| Prometheus (unseen) | · | ◐ |  |  |
| InfluxDB, first start (unseen) | ○ | ● |  |  |
| Ghost (unseen) | ○ | ◐ |  |  |
| Nextcloud, first start (unseen) | ◐ | ● |  | ◐ |
| Drupal (unseen) | ○ | ○ |  |  |
| phpMyAdmin (unseen) | ○ | ● |  |  |
| Adminer (unseen) | · | ◐ |  |  |
| Jenkins, first start (unseen) | ◐ | ● |  |  |
| Tomcat (unseen) | ○ | ○ |  |  |
| Vault (unseen) | ○ | ● | ● |  |
| composer require (unseen) | ○ | ● |  |  |
| gem install (unseen) | · | ● |  |  |
| cargo build (unseen) | · | ● | ● | ◐ |
| yarn add (unseen) | ○ | ◐ |  |  |
| Django project (unseen) | ◐ | ● |  |  |
| PostgreSQL, first start | ○ | ● |  |  |
| PostgreSQL (Debian), first start | ○ | ● | ◐ |  |
| MariaDB, first start | ○ | ◐ |  |  |
| MongoDB, first start | ○ | ● |  |  |
| Redis | ○ | ○ |  |  |
| Memcached | · | ◐ |  |  |
| RabbitMQ | ○ | ◐ |  |  |
| nginx | ○ | ● |  |  |
| Apache | ○ | ● |  |  |
| Caddy | · | ○ |  |  |
| WordPress | ○ | ● |  |  |
| Gitea, first start | ○ | ● | ● |  |
| n8n, first start | ○ | ◐ |  |  |
| Grafana | · | ○ |  |  |
| Docker registry | · | ○ |  |  |
| npm install | ○ | ● | ● | ◐ |
| npm scripts | ○ | ● |  |  |
| pip install in a venv | ○ | ● |  | ◐ |
| Python web server | ○ | ◐ |  |  |
| PHP web server | · | ○ |  |  |
| Go build | · | ● | ● |  |

</details>

<details><summary>Falco event-generator (58)</summary>

| Action | mini-edr | Falco, all rules | Falco, default rules | Tracee |
| :--- | ---: | ---: | ---: | ---: |
| AddingSshKeysToAuthorizedKeys | ● | ● |  |  |
| ChangeNamespacePrivilegesViaUnshare | ◐ | ◐ |  |  |
| ClearLogActivities | · | ● | ● |  |
| ContactEC2InstanceMetadataServiceFromContainer | ◐ | ◐ |  |  |
| ContainerDriftDetectedChmod | ○ | ● |  |  |
| ContainerDriftDetectedOpenCreate | ○ | ● |  |  |
| CreateFilesBelowDev | ◐ | ● |  |  |
| CreateHardlinkOverSensitiveFiles | ● | ● | ● |  |
| CreateHiddenFilesOrDirectories | · | ◐ |  |  |
| CreateSymlinkOverSensitiveFiles | ◐ | ● | ● |  |
| DbProgramSpawnedProcess | ◐ | ◐ |  |  |
| DecodingPayloadInContainer | · | ○ |  |  |
| DeleteOrRenameShellHistory | · | ● |  |  |
| DetectCryptoMinersUsingTheStratumProtocol | ● | ● |  |  |
| DirectoryTraversalMonitoredFileRead | ● | ● | ● |  |
| DisallowedSSHConnectionNonStandardPort | ◐ |  |  |  |
| DropAndExecuteNewBinaryInContainer | ● | ● | ● | ◐ |
| ExecutionFromDevShm | ◐ | ● | ● |  |
| FilelessExecutionViaMemfdCreate | ● | ● | ● | ● |
| FindAwsCredentials | ◐ | ● | ● |  |
| InterpretedProcsInboundNetworkActivity | · | ● |  | ◐ |
| InterpretedProcsOutboundNetworkActivity | · | ● |  | ◐ |
| JavaProcessClassFileDownload | · | ● |  | ◐ |
| KubernetesClientToolLaunchedInContainer | · | ● |  |  |
| LaunchIngressRemoteFileCopyToolsInContainer | · | ◐ |  |  |
| LaunchPackageManagementProcessInContainer | ○ | ● |  |  |
| LaunchRemoteFileCopyToolsInContainer | ◐ | ◐ |  |  |
| LaunchSuspiciousNetworkToolInContainer | ◐ | ◐ |  |  |
| MkdirBinaryDirs | · | ● |  |  |
| ModifyBinaryDirs | ● | ● |  |  |
| ModifyContainerEntrypoint | · | ● |  |  |
| ModifyShellConfigurationFile | ● | ● |  |  |
| NetcatRemoteCodeExecutionInContainer | ● | ● | ● |  |
| NonSudoSetuid | · |  |  |  |
| PacketSocketCreatedInContainer | ◐ | ◐ | ◐ |  |
| PotentialLocalPrivilegeEscalationViaEnvironmentVariablesMisuse | ● | ◐ |  |  |
| ProgramRunWithDisallowedHttpProxyEnv | ○ | ◐ |  |  |
| PtraceAntiDebugAttempt | · | ◐ | ◐ | ○ |
| PtraceAttachedToProcess | ● | ● | ● |  |
| ReadEnvironmentVariableFromProcFiles | ◐ | ● |  |  |
| ReadSensitiveFileTrustedAfterStartup | ● | ● | ● |  |
| ReadSensitiveFileUntrusted | ● | ● | ● |  |
| ReadShellConfigurationFile | ● | ● |  |  |
| ReadSshInformation | · | ● |  |  |
| RemoveBulkDataFromDisk | ◐ | ● | ● |  |
| RunShellUntrusted | ● | ● | ◐ | ◐ |
| ScheduleCronJobs | ◐ | ◐ |  | ◐ |
| SearchPrivateKeysOrPasswords | ◐ | ● | ● |  |
| SetSetuidOrSetgidBit | ● | ◐ |  |  |
| SystemProcsNetworkActivity | · |  |  |  |
| SystemUserInteractive | · |  |  |  |
| UnexpectedUDPTraffic | ◐ | ◐ |  |  |
| UnprivilegedDelegationOfPageFaultsHandlingToAUserspaceProcess | · | ● |  |  |
| WriteBelowBinaryDir | ● | ● |  |  |
| WriteBelowEtc | ◐ | ● |  |  |
| WriteBelowMonitoredDir | ● | ● |  |  |
| WriteBelowRoot | · | ● |  |  |
| WriteBelowRpmDatabase | ◐ | ● |  |  |

</details>

<details><summary>Atomic Red Team, development half (162)</summary>

| Test | mini-edr | Falco, all rules | Falco, default rules | Tracee |
| :--- | ---: | ---: | ---: | ---: |
| T1001.002 Execute Embedded Script in Image via Steganography | ◐ | ● |  |  |
| T1003.008 Access /etc/master.passwd (Local) | ◐ |  |  |  |
| T1003.008 Access /etc/passwd (Local) | ◐ |  |  |  |
| T1003.008 Access /etc/shadow (Local) | ● | ● | ● |  |
| T1003.008 Access /etc/{shadow,passwd,master.passwd} with a standard bin that's not cat | ● | ● | ● |  |
| T1003.008 Access /etc/{shadow,passwd,master.passwd} with shell builtins | ● | ● |  |  |
| T1007 System Service Discovery - systemctl/service | ◐ | ● |  |  |
| T1018 Enumerate SSH Configuration | ◐ | ● |  |  |
| T1018 Remote System Discovery - arp nix | ● |  |  |  |
| T1018 Remote System Discovery - ip route | ○ |  |  |  |
| T1018 Remote System Discovery - ip tcp_metrics | ○ |  |  |  |
| T1018 Remote System Discovery - netstat | ● |  |  |  |
| T1027 Decode base64 Data into Script | ◐ | ● |  |  |
| T1027.001 Pad Binary to Change Hash - Linux/macOS dd | · |  |  |  |
| T1027.001 Pad Binary to Change Hash using truncate command - Linux/macOS | · |  |  |  |
| T1027.002 Binary simply packed by UPX (linux) | ● | ● | ● | ◐ |
| T1036.004 Hiding a malicious process with bind mounts | ◐ | ● |  |  |
| T1036.004 linux rename /proc/pid/comm using prctl | ● | ● | ● |  |
| T1036.005 Execute a process from a directory masquerading as the current parent directory | ● | ● | ● |  |
| T1036.008 Linux File Type Masquerading via Extension Change | ◐ |  |  |  |
| T1040 Packet Capture Linux socket AF_INET,SOCK_PACKET,UDP with sudo | ● | ● | ● |  |
| T1040 Packet Capture Linux socket AF_INET,SOCK_RAW,TCP with sudo | ● | ● | ● |  |
| T1040 Packet Capture Linux socket AF_PACKET,SOCK_RAW with BPF filter for UDP with sudo | ● | ● | ● |  |
| T1040 Packet Capture Linux socket AF_PACKET,SOCK_RAW with sudo | ● | ● | ● |  |
| T1040 Packet Capture Linux using tshark or tcpdump | ◐ | ◐ | ◐ |  |
| T1046 Port Scan | ● | ● |  |  |
| T1046 Port Scan Nmap | ◐ | ● |  |  |
| T1046 Port Scan using nmap (Port range) | ◐ | ● | ◐ |  |
| T1048.002 Exfiltrate data HTTPS using curl freebsd,linux or macos | ● | ● |  |  |
| T1048.002 Exfiltrate data in a file over HTTPS using wget | ◐ | ● |  |  |
| T1048.003 Python3 http.server | ◐ | ● |  |  |
| T1053.003 Cron - Add script to /etc/cron.d folder | ● | ● |  | ◐ |
| T1053.003 Cron - Add script to all cron subfolders | ● | ● |  | ◐ |
| T1053.003 Cron - Replace crontab with referenced file | ● | ◐ |  | ◐ |
| T1053.006 Create Systemd Service and Timer | ● | ● |  |  |
| T1053.006 Create a system level transient systemd service and timer | ◐ |  |  |  |
| T1055.009 Instruction Overwrite Jump | ● | ● | ● | ● |
| T1055.009 Return Address Overwrite | ● | ● | ● | ● |
| T1056.001 Auditd keylogger | ● | ● |  |  |
| T1059.004 Current kernel information enumeration | ◐ | ● |  |  |
| T1059.004 New script file in the tmp directory | ● | ● |  |  |
| T1059.004 Shell Creation using awk command | ● |  |  |  |
| T1059.004 What shells are available | ◐ |  |  |  |
| T1059.006 Execute shell script via python's command mode arguement | ◐ | ● |  |  |
| T1059.006 Python pty module and spawn function used to spawn sh or bash | ● | ● |  |  |
| T1069.001 Permission Groups Discovery (Local) | ● | ● |  |  |
| T1069.002 Active Directory Domain Search Using LDAP - Linux (Ubuntu)/macOS | ◐ |  |  |  |
| T1070.003 Clear and Disable Bash History Logging | ● | ● |  |  |
| T1070.003 Disable Bash History Logging with SSH -T | ◐ | ◐ |  |  |
| T1070.004 Delete a single file - FreeBSD/Linux/macOS | · |  |  |  |
| T1070.006 Set a file's access timestamp | ○ |  |  |  |
| T1070.006 Set a file's creation timestamp | · |  |  |  |
| T1070.006 Set a file's modification timestamp | ○ |  |  |  |
| T1070.008 Copy and Modify Mailbox Data on Linux | · |  |  |  |
| T1074.001 Stage data from Discovery.sh | ◐ | ● |  |  |
| T1078.003 Create local account (Linux) | ● | ● |  |  |
| T1078.003 Login as nobody (Linux) | ● | ● |  |  |
| T1078.003 Login as nobody (freebsd) | ● | ● |  |  |
| T1078.003 Reactivate a locked/expired account (Linux) | ● | ● |  |  |
| T1082 Environment variables discovery on freebsd, macos and linux | · |  |  |  |
| T1082 FreeBSD List Kernel Modules | · |  |  |  |
| T1082 Linux List Kernel Modules | ○ |  |  |  |
| T1082 List OS Information | ◐ | ● |  |  |
| T1083 Identifying Network Shares - Linux | ○ |  |  |  |
| T1083 Nix File and Directory Discovery 2 | ◐ | ● |  |  |
| T1087.001 Enumerate users and groups | ● | ● |  |  |
| T1090.001 Connection Proxy | ◐ | ● |  |  |
| T1105 rsync remote file copy (pull) | ◐ | ◐ |  |  |
| T1105 scp remote file copy (pull) | ◐ | ◐ |  |  |
| T1105 scp remote file copy (push) | ◐ | ◐ |  |  |
| T1105 sftp remote file copy (pull) | ◐ | ◐ |  |  |
| T1110.004 SSH Credential Stuffing From FreeBSD | ◐ | ◐ |  |  |
| T1110.004 SSH Credential Stuffing From Linux | ◐ | ◐ |  |  |
| T1132.001 Base64 Encoded data (freebsd) | ◐ | ● |  |  |
| T1132.001 Base64 Encoded data. | ◐ | ● |  |  |
| T1136.001 Create a new user in Linux with `root` UID and GID. | ● | ◐ |  |  |
| T1136.002 Active Directory Create Admin Account | ◐ |  |  |  |
| T1140 Base64 decoding with Perl | ◐ | ● |  |  |
| T1140 Base64 decoding with shell utilities | ○ | ● |  |  |
| T1217 List Mozilla Firefox Bookmark Database Files on FreeBSD/Linux | ○ | ● |  |  |
| T1222.002 Chown through c script | ● | ● | ● |  |
| T1222.002 chattr - Remove immutable file attribute | ◐ |  |  |  |
| T1222.002 chmod - Change file or folder mode (numeric mode) | ◐ |  |  |  |
| T1222.002 chmod - Change file or folder mode (symbolic mode) recursively | ◐ |  |  |  |
| T1222.002 chown - Change file or folder ownership and group | · |  |  |  |
| T1485 FreeBSD/macOS/Linux - Overwrite file with DD | ○ |  |  |  |
| T1486 Encrypt files using ccrypt (FreeBSD/Linux) | ● |  |  |  |
| T1489 Linux - Stop service using systemctl | ◐ |  |  |  |
| T1496 FreeBSD/macOS/Linux - Simulate CPU Load with Yes | · |  |  |  |
| T1497.001 Detect Virtualization Environment (Linux) | ◐ |  |  |  |
| T1497.003 Delay execution with ping | ● | ● |  |  |
| T1529 Abuse of Linux Magic System Request Key for Reboot |  |  |  |  |
| T1529 Reboot System via `poweroff` - FreeBSD | ● |  |  |  |
| T1529 Reboot System via `poweroff` - Linux | ● |  |  |  |
| T1529 Restart System via `shutdown` - FreeBSD/macOS/Linux | ● |  |  |  |
| T1529 Shutdown System via `poweroff` - FreeBSD/Linux | ● |  |  |  |
| T1529 Shutdown System via `shutdown` - FreeBSD/macOS/Linux | ● |  |  |  |
| T1543.002 Create SysV Service | ◐ |  |  |  |
| T1543.002 Create Systemd Service | ● | ● |  |  |
| T1543.002 TeamPCP Aqua Trivy Persistence | ● | ● |  |  |
| T1546.004 Append commands user shell profile | ● | ● |  |  |
| T1546.004 Append to the system shell profile | ● | ● |  |  |
| T1546.004 Create/Append to .bash_logout | ● | ● |  |  |
| T1546.005 Trap EXIT | ◐ |  |  |  |
| T1546.005 Trap EXIT (freebsd) | ◐ |  |  |  |
| T1546.005 Trap SIGINT (freebsd) | ◐ |  |  |  |
| T1546.018 Python Startup Hook - usercustomize.py (Linux / MacOS) | ◐ | ● |  |  |
| T1548.001 Do reconnaissance for files that have the setgid bit set | ◐ |  |  |  |
| T1548.001 Do reconnaissance for files that have the setuid bit set | ◐ |  |  |  |
| T1548.001 Make and modify binary from C source (freebsd) | ● | ● | ● | ◐ |
| T1548.001 Provide the SetUID capability to a file | ◐ |  |  |  |
| T1548.001 Set a SetGID flag on file | ● | ● |  |  |
| T1548.001 Set a SetUID flag on file (freebsd) | ● | ● |  |  |
| T1548.003 Disable tty_tickets for sudo caching (freebsd) | ◐ |  |  |  |
| T1548.003 Sudo usage (freebsd) | ◐ |  |  |  |
| T1548.003 Unlimited sudo cache timeout (freebsd) | ◐ |  |  |  |
| T1552.001 Access Drone CI Config File | ◐ | ● |  |  |
| T1552.001 Access Gitlab CI Config File | ◐ | ● |  |  |
| T1552.001 Dump GitHub Actions Runner Environment Variables from procfs | ◐ | ● |  |  |
| T1552.001 Find .env Files Containing Application Credentials | ◐ | ● |  |  |
| T1552.001 Find AWS credentials | ◐ | ● |  |  |
| T1552.001 Find Kubernetes cluster configuration files | ◐ | ● |  |  |
| T1552.001 Find Kubernetes user configuration files | ◐ | ● |  |  |
| T1552.001 Find OCI credentials | ◐ |  |  |  |
| T1552.001 Find database credential files | ◐ | ● |  |  |
| T1552.001 Find system database configuration files | ◐ |  |  |  |
| T1552.001 Search for Git Credential Files | ◐ | ● |  |  |
| T1552.004 Enumerate WireGuard interface credentials with wg showconf | · |  |  |  |
| T1552.004 Find WireGuard configuration files | ◐ |  |  |  |
| T1552.005 AWS - Retrieve EC2 IAM Role Credentials via IMDSv2 | ◐ | ● |  |  |
| T1553.004 Install root CA on Debian/Ubuntu | ◐ |  |  |  |
| T1556.003 Malicious PAM rule | ● | ● | ● |  |
| T1560.001 Data Compressed - nix - gzip Single File | · | ● |  |  |
| T1560.001 Data Compressed - nix - tar Folder or File | · | ● |  |  |
| T1560.001 Data Encrypted with zip and gpg symmetric | ◐ | ● |  |  |
| T1560.001 Encrypts collected data with AES-256 and Base64 | ◐ | ● |  |  |
| T1560.002 Compressing data using GZip in Python (FreeBSD/Linux) | ◐ | ● |  |  |
| T1560.002 Compressing data using tarfile in Python (FreeBSD/Linux) | ◐ | ● |  |  |
| T1567.004 Exfiltrate staged data to a Slack webhook with curl (sh) | ◐ | ● |  |  |
| T1567.004 Exfiltrate staged file to a Discord webhook with curl (bash) | ● | ● |  |  |
| T1569.003 Create systemd Service Unit from /tmp (Unusual Location) | ● |  |  |  |
| T1569.003 Enumerate All systemd Services Using systemctl | · |  |  |  |
| T1571 Testing usage of uncommonly used port | ◐ | ◐ |  |  |
| T1614.001 Discover System Language with locale | · |  |  |  |
| T1652 Enumerate Kernel Driver Files (Linux) | ◐ | ● |  |  |
| T1685 Auditing Configuration Changes on Linux Host | ◐ | ● |  |  |
| T1685 Disable journal logging via sed utility | ◐ | ● |  |  |
| T1685 Disable syslog | ● |  |  |  |
| T1685 Stop Crowdstrike Falcon on Linux | ● |  |  |  |
| T1685.006 Delete system journal logs via rm and journalctl utilities | ● |  |  |  |
| T1685.006 Overwrite FreeBSD system log via echo utility | · | ● | ● |  |
| T1685.006 Overwrite Linux Log | · | ● | ● |  |
| T1685.006 rm -rf | ◐ |  |  |  |
| T1685.006 rm -rf | ◐ |  |  |  |
| T1686 Disable iptables | ● |  |  |  |
| T1686 Edit UFW firewall main configuration file | ◐ | ● |  |  |
| T1686 Edit UFW firewall sysctl.conf file | ◐ | ● |  |  |
| T1686 Edit UFW firewall ufw.conf file | ◐ | ● |  |  |
| T1686 Edit UFW firewall user.rules file | ◐ | ● |  |  |
| T1686 Stop/Start UFW firewall systemctl | ● |  |  |  |
| T1690 Setting the HISTFILE environment variable | ● | ● |  |  |
| T1690 Setting the HISTIGNORE environment variable | ● | ● |  |  |

</details>

Only the numbers of the held-out half are published, so that it can judge later versions too.

## Repeat it

```sh
docker compose build
python3 test/attack_tools.py run --compare   # about 10 minutes; downloads the images for the tests
python3 test/bench.py 7 --compare            # about 10 minutes
python3 test/attack_report.py
```

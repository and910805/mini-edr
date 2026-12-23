# 攻擊工具實測與產品比較

**中文**｜[English](ATTACK-TESTS.en.md)

以兩套公開的攻擊測試工具執行攻擊動作，由 mini-edr、[Falco](https://github.com/falcosecurity/falco) 與 [Tracee](https://github.com/aquasecurity/tracee) **同時觀察同一批容器**。2026-12-23 以 mini-edr v0.1.0 測量（之後版本的重測結果見 [README](README.md#攻擊工具實測與產品比較)），本文由 `test/attack_report.py` 從原始結果產生。

## 結果

數字是出現「中」或「高」級告警的比例，括號內是數量。前三欄越高越好，誤報兩欄越低越好；粗體是該欄最好的結果。依第一欄排序。

| 產品 | Atomic，未看過（175 項） | Atomic，開發用（162 項） | event-generator，開發用（58 項） | 誤報，未看過（20 個） | 誤報，開發用（21 個） |
| :--- | ---: | ---: | ---: | ---: | ---: |
| mini-edr | **74% (130)** | **84% (136)** | 62% (36) | 15% (3) | **0% (0)** |
| Falco，全部規則 | 55% (96) | 61% (99) | **91% (53)** | 75% (15) | 76% (16) |
| Falco，預設規則 | 15% (27) | 11% (18) | 29% (17) | **10% (2)** | 19% (4) |
| Tracee | 7% (13) | 4% (7) | 12% (7) | **10% (2)** | 10% (2) |

- **最能代表真實能力的是兩個「未看過」的欄位。** 撰寫規則時沒有看過這些測試與程式的內容。其餘三欄是撰寫規則時的參考，因此對 mini-edr 有利。
- **只看「高」級時，Falco 全部規則偵測較多**：未看過的攻擊測試為 51%，mini-edr 為 37%。但它在 20 個未看過的正常程式中有 10 個出現「高」級誤報，mini-edr 為 0 個。
- mini-edr 在 41 個正常程式中沒有出現「高」級誤報。未看過的 20 個中，3 個出現「中」級誤報：服務在執行時寫出程式檔（EDR-005），需要設定例外。
- event-generator 是 Falco 專案為自己的規則製作的測試工具，這一欄對 Falco 有利。
- Falco 的預設規則誤報少，偵測到的也少；全部開啟時偵測較多，誤報也多。這是取捨，不是缺陷。

### 未看過的攻擊測試：其他面向

| 產品 | 開發用的一半沒有的技術（19 項） | 命令成功結束（118 項） | 告警的 ATT&CK 編號與測試相同（175 項） |
| :--- | ---: | ---: | ---: |
| mini-edr | 47% (9) | 70% (83) | 38% (67) |
| Falco，全部規則 | 42% (8) | 65% (77) | 10% (17) |
| Falco，預設規則 | 0% (0) | 19% (23) | 3% (5) |
| Tracee | 11% (2) | 10% (12) | 6% (10) |

第一欄是開發用的一半完全沒有同一技術（不分子技術）的測試。最後一欄只比對主技術，且只看「中」以上告警；編號相同只表示分類一致，不代表偵測得更好。

### 告警等級

未看過的攻擊測試（175 項）：

| 產品 | 高 | 中 | 低 | 沒有告警 |
| :--- | ---: | ---: | ---: | ---: |
| mini-edr | 65 | 65 | 13 | 32 |
| Falco，全部規則 | 90 | 6 | 0 | 79 |
| Falco，預設規則 | 26 | 1 | 0 | 148 |
| Tracee | 5 | 8 | 0 | 162 |

正常程式（41 個）：

| 產品 | 高 | 中 | 低 | 沒有告警 |
| :--- | ---: | ---: | ---: | ---: |
| mini-edr | 0 | 3 | 26 | 12 |
| Falco，全部規則 | 21 | 10 | 10 | 0 |
| Falco，預設規則 | 5 | 1 | 0 | 35 |
| Tracee | 0 | 4 | 0 | 37 |

## 方法

| | |
|---|---|
| 攻擊工具 | [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) （MIT）的所有 Linux sh／bash 測試，commit `a0e3f9b`；[Falco event-generator](https://github.com/falcosecurity/event-generator) 0.13.0 （Apache-2.0）的所有 syscall 動作 |
| Falco | 0.45.2，官方映像檔與文件中的最小權限設定。**預設規則**：映像檔內建的 stable 規則 5.2.0。**全部規則**：另加 incubating 6.0.1 與 sandbox 6.2.0，並開啟其中 14 條預設關閉的規則，設定 `rule_matching=all` 讓每條符合的規則都回報；這不是 Falco 的預設組合，用來呈現它最多能偵測到什麼。兩者在偵測測試中來自同一次執行，預設規則一欄只取 stable 規則的告警；效能測試則分別執行 |
| Tracee | 0.24.1，官方映像檔，全部內建特徵 |
| mini-edr | 預設設定，沒有例外，沒有 IP 情資 |
| 執行方式 | 每項測試在新的容器中執行，沒有網路，也沒有額外權限。由名為 `apache2` 的程序啟動，代表被入侵的網站服務；三個產品的規則都認得這個名稱 |
| 計分 | 該容器出現「中」以上告警。Falco 的 Notice 視為中，Warning 以上視為高；Tracee 的嚴重度 2 視為中，3 視為高 |
| 對照 | 以同樣的方式執行無害命令：Atomic 的對照是建立暫存檔、`$(date)` 與執行腳本，event-generator 的對照是執行複製的程式。**被觸發的規則在該欄不算偵測，三個產品都一樣**，清單見下；在正常程式中仍算誤報 |
| 未看過的一半 | 依測試編號的 SHA-256 分成兩半，其中一半只看數量，不看內容 |
| 環境 | Docker Desktop, WSL2, Linux 6.18, 16 CPU |
| 偵測測試中遺失的事件 | mini-edr 0；Falco 與 Tracee 沒有回報遺失 |

## 解讀時要知道的事

1. **由作者自己測量**，每項測試一次，在一台電腦上。歡迎用下方指令重現。
2. 規則是在看著 event-generator、Atomic Red Team 的開發用一半，以及 21 個正常程式的情況下寫成的。Falco 與 Tracee 沒有針對它們調校，所以這三欄對 mini-edr 有利。
3. 兩半依「測試」而非「技術」區分，許多未看過的測試與開發用測試只有細節不同；完全沒看過的技術另外列在「其他面向」。調校期間看過幾次這一半的總數，沒有看過內容；未看過的正常程式只在規則定版後測量一次。
4. **mini-edr 只判斷服務啟動的程式。** 直接以 `docker exec`、ssh 或排程執行同樣的命令，或由它不認識的程式啟動時，告警會少很多；Falco 與 Tracee 監看所有程式。這是 mini-edr 誤報少的主要原因，也是它的限制。例如未看過的 20 個正常程式中，有 7 個（NATS、Traefik、Mosquitto、Prometheus、InfluxDB、Vault、cargo）不是它認得的服務，行為規則不會檢查；其餘 13 個中有 3 個出現誤報。
5. Atomic 的 423 項中有 337 項能執行，event-generator 的 66 項中有 58 項。未計入的是缺少必要條件、以結束代碼 2、126 或 127（用法錯誤或找不到程式）結束，以及 event-generator 在容器中自行略過的動作。容器拒絕該動作或因為沒有網路而失敗，仍算執行。mini-edr 主要看命令，所以也會回報被拒絕的動作；有些 Falco 規則要等系統呼叫成功。只計結束代碼為 0 的命令時，結果見「其他面向」。
6. 誤報只看每個程式第一次啟動後約 40 秒，沒有實際負載，不是正式環境的誤報率。
7. **沒有測量商業 EDR**，也不宣稱與它們的比較結果。它們通常還有自動回應、集中管理與雲端分析，不在這項測試的範圍。

## 不計分的規則

每項 Atomic 測試都由網站服務啟動 shell 開始。Falco 的預設規則 `Run shell untrusted`、Tracee 的 `Web server spawned a shell` 與 mini-edr 的 EDR-001、EDR-002 會回報這個動作，但無害命令同樣會觸發，因此不計。表中的數字是各產品在這個 shell 之外還回報了什麼。如果全部計入，未看過的攻擊測試為：mini-edr 88%；Falco，全部規則 100%；Falco，預設規則 100%；Tracee 100%。

- mini-edr, event-generator: `EDR-006`, `EDR-007`, `Sigma: Potentially Suspicious Execution From Tmp Folder`
- mini-edr, Atomic Red Team: `EDR-001`, `EDR-002`, `EDR-007`, `Sigma: Execution Of Script Located In Potentially Suspicious Directory`, `Sigma: File Deletion`
- Falco，全部規則, event-generator: `Container Drift Detected (chmod)`, `Container Run as Root User`, `Drop and execute new binary in container`, `Launch Sensitive Mount Container`
- Falco，全部規則, Atomic Red Team: `Container Run as Root User`, `Launch Sensitive Mount Container`, `Run shell untrusted`, `Web Server Spawned Shell`
- Falco，預設規則, event-generator: `Drop and execute new binary in container`
- Falco，預設規則, Atomic Red Team: `Run shell untrusted`
- Tracee, event-generator: 無
- Tracee, Atomic Red Team: `Web server spawned a shell`

例外：event-generator 有三個動作本身就是「放入並執行程式」，對它們而言，複製程式所觸發的規則仍然計分。

## 逐項結果

● 高　◐ 中　○ 低　· 沒有告警，但 mini-edr 的輸出有相關事件　空白：沒有

<details><summary>正常程式（41 個）</summary>

| 程式 | mini-edr | Falco，全部規則 | Falco，預設規則 | Tracee |
| :--- | ---: | ---: | ---: | ---: |
| MySQL, first start（未看過） | ○ | ● |  |  |
| Valkey（未看過） | ○ | ○ |  |  |
| NATS（未看過） | · | ○ |  |  |
| Traefik（未看過） | · | ○ |  |  |
| Mosquitto（未看過） | ○ | ◐ |  |  |
| Prometheus（未看過） | · | ◐ |  |  |
| InfluxDB, first start（未看過） | ○ | ● |  |  |
| Ghost（未看過） | ○ | ◐ |  |  |
| Nextcloud, first start（未看過） | ◐ | ● |  | ◐ |
| Drupal（未看過） | ○ | ○ |  |  |
| phpMyAdmin（未看過） | ○ | ● |  |  |
| Adminer（未看過） | · | ◐ |  |  |
| Jenkins, first start（未看過） | ◐ | ● |  |  |
| Tomcat（未看過） | ○ | ○ |  |  |
| Vault（未看過） | ○ | ● | ● |  |
| composer require（未看過） | ○ | ● |  |  |
| gem install（未看過） | · | ● |  |  |
| cargo build（未看過） | · | ● | ● | ◐ |
| yarn add（未看過） | ○ | ◐ |  |  |
| Django project（未看過） | ◐ | ● |  |  |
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

| 動作 | mini-edr | Falco，全部規則 | Falco，預設規則 | Tracee |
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

<details><summary>Atomic Red Team，開發用的一半（162 項）</summary>

| 測試 | mini-edr | Falco，全部規則 | Falco，預設規則 | Tracee |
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

未看過的一半只公布數量，之後的版本才能繼續用它驗收。

## 重現

```sh
docker compose build
python3 test/attack_tools.py run --compare   # 約 10 分鐘，會下載測試用的映像檔
python3 test/bench.py 7 --compare            # 約 10 分鐘
python3 test/attack_report.py
```

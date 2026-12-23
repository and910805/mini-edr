# 偵測規則

[English](rules.en.md)｜[回 README](../README.md)

mini-edr 有兩組規則：本專案的 29 條行為規則（EDR-001 至 EDR-029），以及 131 條 SigmaHQ 規則。本頁說明前者的條件、用意、常見的正常情況與查證方向。

## 名詞

| 名詞 | 意義 |
|---|---|
| 服務 | 對外提供服務或執行其程式碼的程序：node、java、php、python、ruby、nginx、Apache、PostgreSQL、Redis 等。以 `-services` 可加入其他名稱 |
| 服務的子程序 | 由服務啟動的程序，不論中間隔了幾層 |
| 經由 shell | 服務啟動 shell，再由 shell 啟動該程式 |
| 安裝程式 | 正在安裝套件的 npm、pip、composer 等，以及它們啟動的程序。寫入並執行程式檔是它們的工作，因此 005、007、013、018、028 不套用，它們寫入的檔案不列入 006，004 只保留登入與排程檔，021 至 027 只保留 high 等級。其他規則照常套用，因為惡意套件會讀取憑證（012）、建立連結（029）或下載程式（008）；安裝時下載檔案的正常腳本也可能出現 008。服務啟動安裝程式時，由 EDR-022 告警（low）。套件管理程式本身被服務寫入或修改過時，不再視為安裝程式 |

以管理系統為目的的工具（Ansible、Puppet、Chef、cloud-init、dnf 等）不視為服務。

規則只看服務及其子程序，三條例外：EDR-006（執行服務寫入的檔案）、EDR-009（IP 情資）與 EDR-016 的核心設定適用於容器內所有程序。因此管理者以 `docker exec` 執行的 shell 命令，以及以 shell 寫成的啟動腳本，通常不會觸發。

程式以檔案的真實名稱辨識，不是啟動時所用的名稱：以連結 `/tmp/x` 啟動 `/bin/sh`，仍視為 shell。安裝程式則以實際執行的腳本或模組判斷，因此 `python3 -c '程式碼' npm install` 不算安裝。

服務以程式名稱辨識：以 python、node、perl 或 php 執行的命令與腳本，本身就視為服務。[Sigma 規則](#sigma-規則)則適用於所有程序。

## 等級

| 等級 | 意義 |
|---|---|
| high | 服務正常運作時幾乎不會出現，應立即查看 |
| medium | 攻擊常見，部分正常程式也會做。確認後可加入[例外清單](../exceptions.example.yaml) |
| low | 只作為線索，用來補足其他告警的前後經過 |

## 規則一覽

| 規則 | 等級 | 條件 | ATT&CK |
|---|---|---|---|
| **執行** | | | |
| [EDR-001](#edr-001) | low | 服務啟動 shell | T1059.004 |
| [EDR-002](#edr-002) | medium | 服務啟動的 shell，命令列含命令替換 | T1059.004、T1190 |
| [EDR-006](#edr-006) | high／medium／low | 執行服務寫入的檔案，或服務改了名稱的系統程式 | T1105、T1036.003 |
| [EDR-013](#edr-013) | high／medium | 服務啟動程式時，參數會執行其他程式碼 | T1059 |
| [EDR-015](#edr-015) | high／medium／low | 服務啟動的程式在磁碟上沒有檔案，或啟動方式掩蓋了它是哪個程式 | T1620、T1036 |
| [EDR-026](#edr-026) | high／medium | 資料庫或網頁伺服器啟動其他程式 | T1190 |
| [EDR-027](#edr-027) | high／medium | 服務開啟互動式 shell 或終端機 | T1059.004、T1059.006 |
| [EDR-011](#edr-011) | medium／high | 服務崩潰 | T1190、T1499.004 |
| **探查** | | | |
| [EDR-003](#edr-003) | high／medium／low | 服務執行探查命令 | T1033、T1082、T1016、T1049 |
| [EDR-028](#edr-028) | medium | 一分鐘內執行多種探查命令 | T1082 |
| [EDR-021](#edr-021) | high／medium／low | 服務啟動入侵者常用的工具 | T1046、T1095、T1572、T1110 等 |
| **檔案** | | | |
| [EDR-004](#edr-004) | high／medium／low | 服務寫入系統檔、登入相關檔案或系統設定 | T1053.003、T1098.004、T1543.002 等 |
| [EDR-005](#edr-005) | medium／low | 服務寫入程式檔 | T1505.003 |
| [EDR-007](#edr-007) | low | 服務在暫存目錄建立檔案 | — |
| [EDR-010](#edr-010) | high | PHP 上傳的檔案存成可執行的檔名 | T1505.003、T1190 |
| [EDR-029](#edr-029) | medium | 服務建立指向敏感位置的符號連結 | T1552.001 |
| **憑證** | | | |
| [EDR-012](#edr-012) | high／medium | 服務讀取憑證檔 | T1003.008、T1552、T1528 |
| [EDR-023](#edr-023) | medium | 服務搜尋金鑰、密碼或 setuid 程式 | T1552.001、T1552.004、T1548.001 |
| **連線** | | | |
| [EDR-008](#edr-008) | high／medium | 服務啟動的 shell 或其子程序對外連線 | T1059.004、T1105 |
| [EDR-009](#edr-009) | 依情資 | 連線到情資清單中的位址 | T1071 |
| [EDR-014](#edr-014) | high／medium | 服務連線到不該碰觸的內部位址 | T1552.005、T1190 |
| [EDR-020](#edr-020) | medium | 服務開啟可擷取封包的 socket | T1040 |
| **權限與脫離容器** | | | |
| [EDR-016](#edr-016) | high／medium | 可能用於脫離容器的核心設定或程序記憶體 | T1611、T1055.009 |
| [EDR-018](#edr-018) | high | 服務將程式設為 setuid 或 setgid | T1548.001 |
| [EDR-019](#edr-019) | high／medium | 服務存取其他程序的記憶體 | T1055.008 |
| **妨礙防禦與破壞** | | | |
| [EDR-017](#edr-017) | high／medium | 服務清除日誌或命令紀錄 | T1070.003、T1685.006、T1690 |
| [EDR-022](#edr-022) | high／medium／low | 服務執行系統管理工作 | T1136.001、T1053.003、T1543.002、T1486 等 |
| [EDR-024](#edr-024) | high／medium | 服務關閉防護或防火牆 | T1685、T1686 |
| [EDR-025](#edr-025) | high | 服務啟動挖礦程式 | T1496.001 |

ATT&CK 編號採用 2026 年的版本；部分技術在該版重新編號，例如原 T1562.001 現為 T1685。

## 執行

### EDR-001

**服務啟動 shell（low）。** 命令注入的第一步，但許多正常程式也這樣做，例如 `sh -c "which npm"`，因此只作為線索。

查證：看 `args` 中的命令是否為程式碼裡固定的字串。

### EDR-002

**服務啟動的 shell，命令列含 `$(…)` 或反引號（medium）。** 使用者輸入被接進命令時，攻擊者常用命令替換夾帶另一個命令。只有算術運算 `$((…))` 不算。

常見的正常情況：以 shell 寫成的啟動或排程命令。

### EDR-006

**執行服務寫入的檔案。** 以檔案的 inode 與路徑辨識，改名後仍認得。

| 等級 | 情況 |
|---|---|
| high | 直接執行該檔案 |
| medium | 交給 shell 或直譯器執行，例如 `sh /srv/x`；工作排程程式也會這樣做 |
| medium | 直譯器已經啟動，服務才放入它要讀取的腳本 |
| medium | 服務給了規則會檢查的系統程式（shell、`id`、`curl`、`nc` 等）另一個名稱，或以該名稱啟動它，例如 `/tmp/x` 指向 `/bin/sh`；或以服務、shell 的名稱啟動其他系統程式，例如 `/tmp/mysqld` 指向 `/usr/bin/sort`。這是偽裝成其他程式的手法 |
| low | 其他系統程式以服務給的名稱啟動；以 `node .` 執行的資料夾中，`package.json` 由服務寫入 |

每個容器記住最近寫入的 10,000 個檔案，以及 10,000 個新名稱。

### EDR-013

**服務啟動程式時，參數會執行其他程式碼。** 參數注入（argument injection）的特徵：攻擊者控制的是參數，不是命令。

| 程式 | 參數 | 等級 |
|---|---|---|
| git | `--upload-pack`、`--receive-pack`、`--exec`、`grep -O`、`ext::`、`core.sshCommand` 等設定 | high |
| tar | `--checkpoint-action=exec`、`--to-command`、`-I`、`-F` | high |
| ssh、scp、sftp | `ProxyCommand`、`LocalCommand`、`KnownHostsCommand`；scp 與 sftp 的 `-S` | high |
| java | `-javaagent`、`-agentpath`、`-XX:OnError` 等 | medium |

無害的值不告警，例如 `--upload-pack=git-upload-pack`、`-I zstd`、`core.hooksPath=/dev/null`。

常見的正常情況：java 的監控代理程式。

### EDR-015

**服務啟動的程式在磁碟上沒有檔案，或啟動方式掩蓋了它是哪個程式。** 用來避開檔案掃描與以名稱比對的規則。

| 等級 | 情況 |
|---|---|
| high | 程式以 `memfd_create` 建立於記憶體，或執行前已刪除 |
| medium | 以已開啟的檔案執行腳本，例如 `bash /proc/self/fd/4`，無法得知腳本是否存在於磁碟 |
| medium | 無法得知實際執行的是哪個程式或腳本，例如路徑經過過多連結、超過 48 層，或經由其他程序的目錄 |
| low | 透過動態連結器啟動程式，例如 `/lib64/ld-linux-x86-64.so.2 /bin/sh`。`ldd` 也會這樣做 |

程式的真實名稱仍會用來比對其他規則：以動態連結器啟動的 shell 同樣觸發 EDR-001 等規則。

### EDR-026

**資料庫或網頁伺服器啟動其他程式。** 這些程式平常不需要啟動別的程式；SQL 注入搭配 `COPY … FROM PROGRAM` 之類的功能時會出現。

| 等級 | 程式 |
|---|---|
| high | Redis、Valkey、Memcached、MongoDB、nginx、OpenResty |
| medium | PostgreSQL、MySQL、MariaDB；備份與複寫也會啟動程式 |

### EDR-027

**服務開啟互動式 shell（`bash -i`），或以 Python 的 `pty` 建立終端機（high）。** 有人正在手動操作。同時以 `-c` 指定命令時為 medium，因為有些程式用這種方式載入使用者的環境設定。

### EDR-011

**服務因 SIGSEGV、SIGABRT、SIGBUS、SIGILL、SIGFPE 結束（medium）；同一容器的同一服務一分鐘內達三次（high）。** 記憶體安全漏洞的利用常需要多次嘗試。

常見的正常情況：程式本身的錯誤。無論原因為何，都值得查看。

## 探查

### EDR-003

**服務執行探查命令。** 攻擊者取得執行能力後，通常先確認身分與環境。

| 等級 | 情況 |
|---|---|
| high | 經由 shell 執行 `whoami`、不帶選項的 `id`、`ifconfig`、`netstat`、`ss`、`arp` |
| medium | 服務直接執行 `whoami` 或 `id`，未經 shell |
| low | 經由 shell 執行 `uname`、`hostname`、`lscpu`、`ip`、`id -u`；啟動腳本常用這些命令判斷環境 |

### EDR-028

**服務在一分鐘內執行五種以上顯示系統資訊的命令（medium）。** 單一命令意義不大，短時間內出現多種則像是有人在了解環境。包含 `ps`、`mount`、`df`、`lsof`、`last`、`getent`、`dmesg` 等。

### EDR-021

**服務啟動入侵者常用的工具。** 以程式名稱辨識。

| 等級 | 種類 | 例子 |
|---|---|---|
| high | 密碼破解 | hydra、john、hashcat |
| high | 提權檢查、脫離容器、竊取密碼 | linpeas、pspy、deepce、mimipenguin |
| medium | 掃描 | nmap、masscan、nikto、sqlmap |
| medium | 原始連線 | nc、socat、telnet；只檢查埠是否開啟的 `nc -z` 為 low |
| medium | 通道與匿名連線 | chisel、frpc、ngrok、tor |
| medium | 檔案傳輸與遠端執行 | scp、sftp、ftp、ssh；由 git、rsync 等啟動的 ssh 不算 |
| medium | 封包擷取 | tcpdump、tshark |

常見的正常情況：以 ssh 或 scp 部署的 CI／CD 服務。

## 檔案

### EDR-004

**服務寫入系統檔、登入相關檔案或系統設定。**

| 等級 | 位置 |
|---|---|
| high | 排程（`/etc/cron*`、`/var/spool/cron`）；帳號與權限（`/etc/passwd`、`/etc/shadow`、`/etc/sudoers`、`/etc/pam.d`）；開機與登入時執行（systemd、`init.d`、`rc.local`、`.bashrc` 等）；遠端登入（`.ssh/authorized_keys`、`.ssh/config`）；動態連結器（`/etc/ld.so.preload`）；系統程式與函式庫（`/bin`、`/usr/bin`、`/lib` 等） |
| medium | 日誌、稽核、防火牆、套件來源、信任的憑證、`/etc/hosts` 等設定；套件資料庫；`/dev` 下的一般檔案；在 `/etc` 新建其他檔案 |
| low | 改寫 `/etc` 下既有的其他檔案 |

改名、建立 hard link 或符號連結到這些位置也算。安裝程式只豁免系統程式與設定的部分。服務以 apt、dnf、apk 等安裝系統套件時，只由 EDR-022 告警一次，不會每個檔案各告警一次；登入與排程檔例外。

常見的正常情況：代管 Git 的服務會改寫自己的 `authorized_keys`。

### EDR-005

**服務寫入程式檔（medium）。** 副檔名為 `.php`、`.jsp`、`.aspx`、`.js`、`.py`、`.sh`、`.so` 等，或檔名為 `.htaccess`、`.user.ini`。網頁後門（web shell）的典型行為。寫入 `.cache` 目錄時為 low，但網頁伺服器可直接執行的檔案（`.php`、`.jsp` 等）仍為 medium。以符號連結建立這類檔名也算，函式庫（`.so`）的連結除外。Python 自動產生的 `__pycache__` 為 low；`.pth` 只在 `site-packages` 中才算，因為 Python 會執行其中的內容，其他位置的 `.pth` 大多是模型檔。

常見的正常情況：範本引擎編譯快取、應用程式自我更新、前端建置。固定位置可用 `path` 條件加入例外。

### EDR-007

**服務在 `/tmp`、`/var/tmp`、`/dev/shm` 建立檔案（low）。** 只作為線索。

### EDR-010

**PHP 上傳的檔案存成可執行的檔名（high）。** PHP 先將上傳檔存為 `/tmp/phpXXXXXX`，應用程式再改名。改名後的副檔名若為 `.php` 等，表示上傳檢查沒有擋下。

儲存位置在另一個檔案系統（例如 volume）時，PHP 以複製取代改名，此時由 EDR-005 告警。

### EDR-029

**服務建立符號連結，指向密碼檔、憑證、系統目錄或 Docker socket（medium）。** 解壓縮與檔案服務的漏洞常以此讀寫原本碰不到的檔案。目標過長而無法記錄時也會告警。連結本身放在系統檔或登入檔的位置時，由 EDR-004 告警。

## 憑證

### EDR-012

**服務讀取憑證檔。**

| 等級 | 檔案 |
|---|---|
| high | `/etc/shadow`、`/etc/gshadow` 及其備份；`/proc/kcore` |
| medium | `/proc/<pid>/environ`；Kubernetes 服務帳號的 token；AWS 與 Google Cloud 憑證；`.git-credentials`、`.netrc`、`.pgpass`、`.my.cnf`、`.npmrc`、`.pypirc`、`.htpasswd`；SSH 私鑰、`known_hosts`、`authorized_keys`；`.bash_history` 等命令紀錄 |
| medium | `.env` 與 `wp-config.php`，由服務啟動的其他程式讀取時 |

`su`、`sshd`、`passwd` 等帳號工具，以及讀取自身憑證的程式（ssh 讀 SSH 私鑰、git 讀 `.git-credentials`、nginx 讀 `.htpasswd` 等）不觸發。

應用程式自訂的機密檔不在清單內，因為無法由檔名得知。

### EDR-023

**服務以 `find`、`grep -r` 等工具搜尋私鑰、密碼、雲端憑證或 setuid 程式（medium）。**

## 連線

### EDR-008

**服務啟動的 shell 對外連線（high），或服務經由 shell 啟動的程式對外連線（medium）。** 前者是反向 shell 的典型行為，後者常見於下載工具。不含本機位址。

### EDR-009

**連線到情資清單中的位址。** 等級依清單而定，告警會附上清單名稱與下載日期。需要先執行 `intel/update.py`。

### EDR-014

**服務連線到不該碰觸的內部位址。** 伺服器端請求偽造（SSRF）的特徵。

| 等級 | 情況 |
|---|---|
| high | 內部位址寫成 IPv6 形式，例如 `64:ff9b::a9fe:a9fe`，常用來繞過檢查 |
| medium | 雲端 metadata 服務，例如 `169.254.169.254`；雲端 SDK 也會連線 |

### EDR-020

**服務開啟 packet socket 或 raw socket（medium）。** 可擷取或偽造封包。`ping`、`traceroute`、DHCP 用戶端與 ICMP 不算。

## 權限與脫離容器

### EDR-016

**可能用於脫離容器的核心設定或程序記憶體。**

| 等級 | 情況 |
|---|---|
| high | 容器內任何程序以寫入模式開啟 `core_pattern`、`modprobe`、`hotplug`、`uevent_helper` 或 cgroup 的 `release_agent`。核心會在主機上執行這些設定指定的程式 |
| high | 容器內任何程序以寫入模式開啟 `/proc/sysrq-trigger`，可使主機停止 |
| medium | 服務以寫入模式開啟 `/proc/<pid>/mem` |

一般容器中，前兩列的檔案是唯讀的，開啟會失敗，也就不會有告警；出現 high 告警代表容器的權限過大。`/proc/<pid>/mem` 不同：程序在一般容器中也能寫入自己的記憶體，是注入程式碼的常見方式，應查看是哪個程式開啟。

### EDR-018

**服務將程式設為 setuid，或設為 setgid 且可執行（high）。** 之後任何使用者都能以擁有者的權限執行該程式。安裝程式不算。

### EDR-019

**服務取得其他程序記憶體的存取權（high）。** 包含 `ptrace` 附加與讀取他人的 `/proc/<pid>/mem`。gdb、strace、py-spy 等除錯工具為 medium。

## 妨礙防禦與破壞

### EDR-017

**服務清除紀錄。**

| 等級 | 情況 |
|---|---|
| high | 刪除、清空或改名 `.bash_history` 等命令紀錄；或 `/var/log` 下的 `auth.log`、`syslog`、`audit.log`、`wtmp` 等系統日誌 |
| medium | 服務啟動的程式刪除或清空網頁伺服器的存取日誌；服務啟動不留命令紀錄的 shell（`unset HISTFILE` 等） |

### EDR-022

**服務執行系統管理工作。** 網站與資料庫沒有理由做這些事。

| 等級 | 例子 |
|---|---|
| high | 載入核心模組、`nsenter`、關機、格式化磁碟、刪除系統目錄 |
| medium | 新增或修改帳號、排程、系統服務；安裝系統套件；掛載；操作 `docker`、`kubectl`；`chattr`、`setcap`；以密碼加密檔案（`gpg -c`、`openssl enc`、`zip -P`）；以 `shred` 銷毀檔案 |
| low | 查詢已安裝的系統套件；以 `touch` 竄改檔案時間；啟動 npm、pip、composer 等來安裝套件或執行命令（例如 `npm start`、`npx`、`bundle exec`），或建立 Python venv |

常見的正常情況：備份工作以密碼加密；管理容器的服務（Portainer、CI runner）。

### EDR-024

**服務停止稽核、防毒、日誌或其他防護程式，關閉 SELinux 或 AppArmor，或清除防火牆規則（high）；新增防火牆規則（medium）。**

### EDR-025

**服務啟動挖礦程式（high）。** 依程式名稱，或參數中的礦池通訊協定（`stratum+tcp`）與演算法名稱辨識，改名也認得。

## Sigma 規則

收錄 [SigmaHQ](https://github.com/SigmaHQ/sigma) `rules/linux` 下的規則，內容未修改，版本記錄於 [`sigma/COMMIT`](../sigma/COMMIT)。

| 類別 | 收錄 | 使用 | 未使用的原因 |
|---|---:|---:|---|
| `process_creation` | 123 | 121 | 2 條需要 `LogonId` |
| `file_event` | 8 | 8 | |
| `network_connection` | 5 | 2 | 3 條需要網域名稱 |

- 缺少必要欄位的規則不使用，以免誤判；`ready` 紀錄會列出。
- `User` 只能辨識 root，其他使用者以 UID 表示。
- Sigma 規則是為整台主機撰寫的，容器的啟動腳本與管理者的操作也會符合。因此**啟動腳本、管理者手動執行或屬於套件安裝的程序，medium 的 Sigma 告警降為 low**；其他等級不變。
- 「Suspicious Web Server Child Process」與「Suspicious Java Children Processes」在子程序為 shell 時，只有一個命令為 low，含有 `;`、`|`、`$` 等可串接命令的符號時為 medium。這兩條規則比對命令中的常見字詞，服務平常也會執行這類命令。
- 告警依授權要求附上規則作者（`rule_author`）與連結（`rule_url`），轉送時請保留。

## 重複與例外

- 相同的告警一分鐘內只輸出一次，次數記錄於 `stats` 的 `repeated`。等級不同，或 medium 以上告警的檔案不同時，不視為重複。兩個例外：EDR-005 以資料夾與副檔名判斷，同一程序一分鐘內在同一資料夾寫入多個同類程式檔只告警一次；EDR-012 將 `/proc` 下的檔案視為同一個。
- 同一容器、同一規則、等級與 ATT&CK 編號的告警，一分鐘內最多輸出 100 筆，其餘計入 `rate_limited`，避免攻擊者以大量告警淹沒日誌。
- 已知的誤報寫入例外清單，以 `-exceptions` 載入，格式見 [exceptions.example.yaml](../exceptions.example.yaml)。被排除的次數記錄於 `suppressed`。

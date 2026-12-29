<p align="center">
  <img src="docs/project-mark.svg" width="72" height="72" alt="mini-edr 標誌">
</p>

<h1 align="center">mini-edr</h1>

<p align="center">
  Linux 容器的執行期威脅偵測與處置
</p>

<p align="center">
  <strong>繁體中文</strong> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="https://github.com/and910805/mini-edr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/and910805/mini-edr/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/and910805/mini-edr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/and910805/mini-edr"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#快速開始"><strong>快速開始</strong></a> ·
  <a href="docs/rules.md">規則</a> ·
  <a href="docs/respond.md">處置</a> ·
  <a href="docs/update.md">更新</a> ·
  <a href="ATTACK-TESTS.md">實測</a>
</p>

使用 eBPF 觀察程序啟動、檔案寫入與對外連線。收到 JSON 告警時，可沿著程序關係追查來源服務，也能先暫停可疑程序，再決定放行或終止。

<p align="center">
  <img src="docs/alerts.svg" width="880" alt="一次實際攻擊的告警：程式碼注入後執行探查命令、讀取密碼檔、寫入程式檔、執行放入的程式、連線到雲端 metadata 服務">
</p>

<p align="center">
  <sub>實際錄製的輸出：攻擊者利用 CVE-2026-134814 在 Node.js 服務中執行程式碼，接著查詢身分、讀取 <code>/etc/shadow</code>、寫入程式檔、執行放入的程式，並連線到雲端 metadata 服務。每一步都有告警。</sub>
</p>

| 偵測規則 | 攻擊偵測率 | 誤報 | 記憶體 | 映像檔 |
|:---:|:---:|:---:|:---:|:---:|
| **160 條** | **74%**<br><sub>175 項預留的 Atomic Red Team 測試</sub> | **15%**<br><sub>20 個預留的正常程式中有 3 個觸發告警，均未達高嚴重度</sub> | **29 MiB** | **4.5 MB**<br><sub>解壓縮後 11 MB</sub> |

**如何解讀這兩個比例**　偵測率與誤報比例來自一台電腦上的 v0.1.0 測試。v0.3.0 另做部分複測，結果適用於當時的測試條件。不同版本與工作負載的表現可能不同，高負載時也可能遺失事件。

[看主控台](docs/console-zh.jpg) · [讀懂告警欄位](docs/events.md) · [查看測試範圍](#防禦能力) · [已知限制](#已知限制)

## 產品介紹

漏洞掃描器告訴你哪個套件有問題。但在修補完成之前，或漏洞尚未公開時，更需要知道的是：**有沒有人正在利用它？**

攻擊者取得執行能力後，通常會在作業系統留下痕跡：啟動 shell、寫入後門、讀取憑證、對外連線。mini-edr 在 Linux 核心觀察這些動作，還原「哪個服務、經由什麼途徑、做了什麼」，再與規則比對，輸出可直接送進日誌系統的告警。

| 適合 | 不適合 |
|---|---|
| 以 Docker 執行網站、API 與資料庫，想掌握執行期狀況的團隊 | 需要在動作發生前阻擋：mini-edr 在告警出現後才暫停程式，已完成的動作不會復原 |
| 需要輕量感測器，並已有日誌系統可接收 JSON 的環境 | 需要集中管理大量主機的操作介面 |
| 資安研究、教學與漏洞重現 | Windows 或 macOS 的端點防護 |

## 畫面介紹

**終端機**：如上圖。以 [`docs/alerts.jq`](docs/alerts.jq) 將告警整理成易讀的格式，並濾除攻擊者可能夾帶的控制字元。

**JSON**：每筆告警一行，可直接送入 Elasticsearch、Splunk、Loki 等日誌系統。以下節錄上圖的 EDR-003 告警，為了閱讀而換行：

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

一筆告警就能回答四個問題：

| 問題 | 欄位 |
|---|---|
| 哪個容器出事？ | `container` |
| 從哪個服務進來？ | `chain`：`sh > node > sh > id` 表示啟動腳本啟動 node，node 再經由 shell 執行 `id` |
| 執行了什麼？ | `args` 與 `parent_args` |
| 屬於哪種手法？ | `rule`、`severity` 與 `attack`（MITRE ATT&CK） |

完整欄位見[輸出格式](docs/events.md)。

**主控台（選用）**：告警出現時先暫停可疑的程式，再由你決定。這張圖是服務經由 shell 執行 `whoami` 之後的畫面，服務本身仍在運作。

<p align="center">
  <img src="docs/console-zh.jpg" width="880" alt="主控台：一個程式已暫停並等待決定，可以放行、標記為誤報或終止">
</p>

## 功能介紹

| 功能 | 說明 |
|---|---|
| **程序關係還原** | 記錄每個程序由誰啟動。經過多層包裝、以 `exec` 取代自己或改名後，仍能追溯到最初的服務 |
| **以服務為中心** | 同樣是執行 `id`，管理者手動執行與網站服務執行的意義不同。行為規則只看服務及其啟動的程式，藉此減少誤報 |
| **29 條行為規則** | 針對容器中的入侵行為撰寫，每條都有[說明、常見的正常情況與 ATT&CK 編號](docs/rules.md) |
| **131 條 Sigma 規則** | 內建 [SigmaHQ](https://github.com/SigmaHQ/sigma) 社群規則，內容未修改，告警附上作者與出處 |
| **IP 情資（選用）** | 比對 Spamhaus DROP、Feodo Tracker、IPsum 或自訂清單 |
| **暫停與放行（選用）** | 暫停服務啟動的可疑程式，服務本身繼續運作。由你決定放行或終止，被暫停的程式放行後從原處繼續。見[處置與通知](docs/respond.md) |
| **通知（選用）** | 將告警送到 Slack、Discord、Telegram 或任何接受 JSON 的網址，內容不含命令列 |
| **記住誤報（選用）** | 確認是誤報後，相同的告警不再出現，也不再暫停；隨時可以移除 |
| **可驗證的更新** | 主控台會提醒有新版。更新前先確認映像檔由公開的原始碼建置，新版無法啟動時還原為舊版。見[更新](docs/update.md) |
| **例外清單** | 以 YAML 記錄已知誤報與原因，可限定啟動關係、命令、路徑或位址 |
| **告警控管** | 相同告警一分鐘內只輸出一次；大量告警會限流，避免攻擊者淹沒日誌 |
| **自我監控** | 每分鐘輸出事件數與遺失數。來不及檢查的事件會計數，不會隱藏 |
| **完整事件紀錄（選用）** | 除了告警，也能輸出所有程式啟動、檔案與連線事件，供事後調查 |

## 防禦能力

### 偵測範圍

| 攻擊階段（ATT&CK） | 偵測的行為 | 規則 |
|---|---|---|
| 初始入侵 | 命令注入、上傳可執行的檔案、服務崩潰、資料庫或網頁伺服器啟動其他程式 | 002、010、011、026 |
| 執行 | shell、參數注入、只存在於記憶體的程式、互動式 shell、放入後執行的檔案 | 001、006、013、015、027 |
| 持續潛伏 | 網頁後門、排程、SSH 金鑰、系統服務、帳號 | 004、005、022 |
| 提升權限、脫離容器 | setuid、讀寫其他程序的記憶體、會在主機上執行程式的核心設定 | 016、018、019 |
| 妨礙防禦 | 清除日誌與命令紀錄、停止防護程式、關閉防火牆 | 017、024 |
| 竊取憑證 | 讀取密碼檔、SSH 私鑰、雲端與 Kubernetes 憑證；搜尋密碼 | 012、023、029 |
| 探查 | 身分、系統與網路查詢，掃描工具 | 003、021、028 |
| 連線與控制 | 反向 shell、通道工具、雲端 metadata（SSRF）、惡意位址、封包擷取 | 008、009、014、020、021 |
| 破壞 | 挖礦、加密或銷毀檔案、刪除系統目錄 | 022、025 |

另有 131 條 Sigma 規則涵蓋上述各階段。

### 攻擊工具實測與產品比較

以公開的攻擊測試工具 [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) 與 [Falco event-generator](https://github.com/falcosecurity/event-generator) 執行攻擊，讓 mini-edr 與兩個知名的開放原始碼產品**同時觀察同一批容器**：

<p align="center">
  <picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/results-zh-dark.svg">
  <img alt="mini-edr、Falco 與 Tracee 的偵測率、誤報、CPU 時間與記憶體比較" src="docs/results-zh-light.svg">
  </picture>
</p>

| 產品 | Atomic，未看過（175 項） | Atomic，開發用（162 項） | event-generator，開發用（58 項） | 誤報，未看過（20 個） | 誤報，開發用（21 個） |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **mini-edr** | **74%** | **84%** | 62% | 15% | **0%** |
| Falco，全部規則 | 55% | 61% | **91%** | 75% | 76% |
| Falco，預設規則 | 15% | 11% | 29% | **10%** | 19% |
| Tracee | 7% | 4% | 12% | **10%** | 10% |

數字是出現「中」或「高」級告警的比例；誤報越低越好。

**「未看過」表示撰寫規則時沒有看過內容，最能代表真實能力。** 粗體是該欄最好的結果。「Falco，預設規則」是安裝後的狀態；「Falco，全部規則」另加 incubating 與 sandbox 規則，並開啟 14 條預設關閉的規則，用來呈現它最多能偵測到什麼。

**解讀時請注意：**

- **無害命令也會觸發的規則不計分。** 每項 Atomic 測試都由網站服務啟動 shell 開始，三個產品都有規則回報這個動作，但無害命令同樣會觸發。表中是各產品在這個 shell 之外還回報了什麼；如果全部計入，Falco 與 Tracee 是 100%，mini-edr 是 88%。
- **面對全新的技術，差距較小。** 許多未看過的測試與開發用測試相近。只看開發時完全沒有的技術（19 項），mini-edr 偵測到 47%，Falco 全部規則 42%。
- **只看「高」級時，Falco 全部規則偵測較多**（51%，mini-edr 37%），但 20 個未看過的正常程式中有 10 個出現「高」級誤報，mini-edr 沒有。
- 攻擊都由一個代表網站服務的程式啟動。**mini-edr 只判斷服務啟動的程式**；從 `docker exec` 或 ssh 執行同樣的命令時，告警會少很多，而 Falco 與 Tracee 監看所有程式。
- event-generator 是 Falco 自己的測試工具，Falco 開啟全部規則時在這一欄領先。mini-edr 的規則則是參考三個「開發用」欄位的內容寫成的。
- 數字來自作者在一台電腦上對 v0.1.0 的一次測量，三個產品同時觀察。v0.3.0 的規則有修改，因此以相同的測試重測 mini-edr：兩組 Atomic 測試與 event-generator 偵測到的數量都相同；41 個正常程式中重測了 18 個，誤報也相同。Falco 與 Tracee 沒有重測。可用[文件中的指令](ATTACK-TESTS.md#重現)重現。沒有測量商業 EDR，因此不宣稱與它們的比較結果。

方法、各項測試的結果（未看過的只公布總數）與其他限制，見[攻擊工具實測](ATTACK-TESTS.md)。

### 真實漏洞實測

以 [cve-repro-2026](https://github.com/and910805/cve-repro-2026) 的 70 個 2026 年 CVE 重現環境測量，對漏洞版與修補版送出相同的攻擊，只計算漏洞造成的差異（以 v0.1.0 測量，之後沒有重測）：

| 漏洞造成的差異 | 撰寫規則時參考的 56 個 | 未看過的 14 個 |
|---|---:|---:|
| 高級告警 | 8 | 1 |
| 只有中級或低級告警 | 8 | 3 |
| 有事件，沒有告警 | 4 | — |
| 看不到差異 | 36 | — |
| 沒有告警，合計 | 40 | 10 |

**約三成的漏洞會觸發告警。** 部分高級告警來自 PoC 執行的查詢指令（如 `id`），攻擊者改用其他指令時可能只剩較低等級的告警。

看不到的大多是越權讀取、加密驗證錯誤與資源耗盡：攻擊過程在作業系統層與正常請求沒有差別，這是所有執行期偵測工具的共同界線。各漏洞的結果與原因見[涵蓋率報告](COVERAGE.md)。

## 效能

|  | **mini-edr** | Falco，全部規則 | Falco，預設規則 | Tracee |
| :--- | ---: | ---: | ---: | ---: |
| 啟動一個程式（原本 345 µs） | +26 µs | +20 µs | **+19 µs** | +115 µs |
| 開啟檔案寫入（原本 4.2 µs） | **+1.3 µs** | +1.7 µs | +1.4 µs | +29.6 µs |
| 開啟檔案讀取（原本 3.8 µs） | **+0.5 µs** | +1.8 µs | +1.5 µs | +29.5 µs |
| 感測器的 CPU 時間 | **0.35 s** | 2.54 s | 0.38 s | 6.91 s |
| 記憶體（含 eBPF） | **29 MiB** | 106 MiB | 101 MiB | 131 MiB |

相同負載：啟動 4,000 個程式，開啟檔案寫入 20,000 次、讀取 100,000 次；7 輪取中位數，每輪順序隨機。粗體是最好的結果。mini-edr 為預設設定；輸出所有事件時，每次程式啟動增加 37 µs 而不是 26 µs，CPU 時間 0.54 秒。在此負載下，mini-edr 與 Falco 預設規則沒有遺失事件，Falco 全部規則在 7 輪中共回報 7 次事件遺失，Tracee 的輸出無法判斷。Falco 的記憶體用量與 CPU 數有關（預設每 2 個 CPU 使用一個緩衝區），CPU 較少的機器會少一些。

換算成日常情況：每秒開啟 1,000 個檔案的服務，讀取時每秒約多花 0.5 毫秒，寫入時約 1.3 毫秒。這些數字來自一台電腦（Docker Desktop，16 CPU），可用 `python3 test/bench.py 7 --compare` 在自己的環境重測。表中數字以 v0.1.0 測得，之後的版本沒有與其他產品一起重測，只和前一版輪流執行 7 輪比較。v0.3.0 與 v0.2.0 相比，CPU 時間 0.40 與 0.38 秒，記憶體 29.6 與 28.4 MiB，每次程式啟動 +30 與 +25 µs（小於各輪之間的變動）；啟用暫停功能後，CPU 時間為 0.41 秒。因此 CPU 時間應視為與 Falco 預設規則相當，而不是較低。

### 負擔低的原因

- **在核心內篩選**：eBPF 程式在核心判斷事件是否需要，不需要的（例如一般的讀取檔案）直接略過，不會切換到使用者空間。這是負擔低的主要原因。
- **快取與限流**：重複的程式啟動不再逐條比對 Sigma 規則；單一容器製造大量事件時會限流，不影響其他容器。
- **單一執行檔**：以 Go 撰寫，執行時不需要其他套件。規則與 eBPF 程式都內嵌在 11 MB 的執行檔中，映像檔沒有作業系統與 shell，啟動快，需要更新的東西也少。

## 技術架構

<p align="center">
  <picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-zh-dark.svg">
  <img alt="mini-edr 架構：容器的系統呼叫進入 Linux 核心，由 eBPF 篩選後經環形緩衝區送到 mini-edr，還原程序樹、比對規則、去除重複，最後輸出 JSON 告警" src="docs/architecture-zh-light.svg">
  </picture>
</p>

<p align="center"><sub>橘色為範例：網站服務經由 shell 執行 <code>id</code>。線條數量僅供示意。預設只輸出告警，不符合任何規則的事件比對後即捨棄。</sub></p>

### 監看的位置

| 類別 | 核心掛鉤點（hook） | 用途 |
|---|---|---|
| 程序 | `sched_process_fork`、`sched_process_exec`、`sched_process_exit` | 還原程序樹、取得命令列、辨識崩潰 |
| 檔案 | `security_file_open`、`security_path_rename`、`security_path_link`、`security_path_symlink`、`security_path_unlink`、`security_path_truncate`、`security_file_truncate`、`security_path_chmod` | 寫入、改名、連結、刪除或清空日誌、setuid、讀取憑證檔 |
| 網路 | `security_socket_connect`、`__inet_stream_connect`、`security_socket_create` | 對外連線（含 TCP Fast Open）、擷取封包的 socket |
| 程序記憶體 | `security_ptrace_access_check` | 讀寫其他程序的記憶體 |

檔案與網路事件取自核心的安全檢查點（LSM hook；TCP Fast Open 另取自 `__inet_stream_connect`），而不是系統呼叫的進入點。此時路徑與位址已由核心讀取完成，攻擊者無法在檢查後更換內容；改用 io_uring 開啟檔案或連線也一樣看得到。

### 設計重點

- **CO-RE**：同一個 eBPF 目的檔適用核心 4.18（RHEL 8）到 6.18、x86-64 與 ARM64，不需要在主機上編譯，也不需要核心標頭檔。啟動時依核心具備的功能選擇掛載方式：優先使用負擔較低的 fentry，不支援時改用 kprobe。
- **程序事件優先**：緩衝區保留四分之一給程序事件。大量檔案寫入蓋不掉程式啟動的紀錄。
- **最小權限**：偵測只需要 `BPF` 與 `PERFMON` 兩項 capability，啟用暫停時另需 `KILL`；不使用 `--privileged`，不掛載 Docker socket；檔案系統唯讀，沒有網路。共用主機的 PID 命名空間，用來列出啟動前就在執行的程序；共用 UTS 命名空間，用來取得主機名稱。主控台是另一個沒有任何權限的容器，兩者只透過一個 socket 溝通。
- **不信任輸入**：命令列、路徑與程式名稱都可能由攻擊者決定，長度受限，輸出時以 JSON 跳脫。解析由記憶體安全的 Go 處理，避免緩衝區溢位出現在高權限的感測器中。

## 快速開始

| 需求 | 確認方式 |
|---|---|
| Linux 核心 5.8 以上，或 RHEL 8.10 系列的 4.18.0-553 | `uname -r` |
| 核心內建型別資訊（BTF） | 檔案 `/sys/kernel/btf/vmlinux` 存在 |
| x86-64 或 ARM64 | `uname -m` |
| Docker 23.0 以上，含 Compose | `docker version`；較舊的版本見[支援的系統](#支援的系統) |

cgroup v1 與 v2 都支援；唯一的例外是 cgroup v1 上的 rootless Podman，它的容器沒有自己的 cgroup，無法辨識，請改用 cgroup v2、以 root 執行的 Podman，或 `-host`。各發行版的實測結果見[支援的系統](#支援的系統)。

```sh
git clone https://github.com/and910805/mini-edr
cd mini-edr
./update.sh                   # 下載最新的正式版，驗證來源後啟動
docker logs mini-edr          # 出現 "type":"ready" 表示已開始監看
```

需要 `git` 與 `curl`。要自行從原始碼建置時，改用 `docker compose up -d --build`。

確認偵測有效：讓一個 Python 服務經由 shell 執行 `id`。

```sh
docker run --rm python:3.13-alpine python3 -c "import os; os.system('id; true')"
docker logs mini-edr | grep EDR-003
```

以易讀的格式持續查看告警（需要 [jq](https://jqlang.org)）：

```sh
docker logs -f mini-edr | jq -rf docs/alerts.jq
```

不使用 Docker 時，可從 [Releases](https://github.com/and910805/mini-edr/releases) 下載執行檔，以 root 執行 `./mini-edr -alerts-only`（不加此選項會輸出所有事件）。它仍然只監看容器，Docker 與 Podman 的容器都能辨識。

### 更新

```sh
./update.sh             # 安裝最新版；--check 只查詢
```

指令稿先驗證映像檔確實由本專案的發布流程建置，再更新；新版無法啟動時還原為舊版。你對 `compose.yaml` 的修改會保留，但 `docker logs` 中較早的告警會隨舊容器刪除，請先保存。mini-edr 不會自行安裝新版，但主控台會提醒你，見[更新](docs/update.md)。

### 啟用暫停與通知

```sh
docker compose -f compose.yaml -f compose.respond.yaml up -d
docker compose -f compose.yaml -f compose.respond.yaml logs console   # 顯示主控台的網址
```

預設在「高」級以上的告警出現時，暫停服務啟動的可疑程式。通知的設定、暫停的範圍與限制見[處置與通知](docs/respond.md)。建議先只看告警一段時間，把已知的誤報加入例外，再啟用。

## 支援的系統

以各發行版的原廠核心在虛擬機中測試。每個核心執行 30 種攻擊，全部都要觸發預期的告警，並確認能辨識感測器啟動前就在執行的服務、沒有容器時的 `-host` 模式，以及暫停、放行與終止程式。虛擬機中沒有 Docker，容器以名稱相同的 cgroup 代替。

| 發行版 | 核心 | x86-64 | ARM64 |
|---|---|:---:|:---:|
| Rocky Linux 8.10（與 RHEL 8.10、AlmaLinux 8.10 同源） | 4.18 | 通過（cgroup v1、v2、混合） | 未測試 |
| Debian 11 | 5.10 | 通過（cgroup v1、v2） | 通過 ¹ |
| Rocky Linux 9（與 RHEL 9、AlmaLinux 9 同源） | 5.14 | 通過（cgroup v1、v2） | 通過 |
| Ubuntu 22.04 | 5.15 | 通過（cgroup v1、v2、混合） | 通過 ² |
| Debian 12 | 6.1 | 通過 | 通過 ¹ |
| openSUSE Leap 15.6 | 6.4 | 通過（cgroup v1、v2） | 未測試 |
| Ubuntu 24.04 | 6.8 | 通過 | 未測試 |
| Debian 13 | 6.12 | 通過 | 通過 |

其他核心 5.8 以上且含 BTF 的發行版應該也能使用，但沒有實測。執行 `python3 test/kernels.py` 可以重現這張表，只需要 Docker 與 Python 3。

**Docker 23.0 之前的版本**（包括 Debian 11 與 12 內附的 20.10）預設只允許具有 `SYS_ADMIN` 的容器使用 eBPF。請升級 Docker，或在 `compose.yaml` 的 `cap_add` 加入 `SYS_ADMIN`。

¹ Debian 的 ARM64 版在核心 6.4 之前還需要 `SYS_ADMIN`：在 `compose.yaml` 的 `cap_add` 加入，或在主機設定 `kernel.perf_event_paranoid=2`。

² 測試的核心是 5.15.0-217。較舊的 5.15.0-170 之前需要與 ¹ 相同的設定（依 Ubuntu 的更新紀錄，沒有實測）。

**不支援**：核心沒有 BTF 或版本過舊的系統，例如 RHEL 7、CentOS 7、RHEL 8.0 到 8.2，以及使用原始 5.4 核心的 Ubuntu 20.04（它的 HWE 5.15 核心符合條件，但沒有實測）。32 位元系統也不支援。RHEL 8.3 到 8.9 沒有實測，請更新到 8.10。

## 設定

在 [`compose.yaml`](compose.yaml) 的 `command` 加入選項，再執行 `docker compose up -d` 套用：

| 選項 | 說明 |
|---|---|
| `-alerts-only` | 只輸出告警。移除後會輸出所有事件 |
| `-services 名稱,名稱` | 將其他程式視為服務，例如自行編譯的 Go 或 Rust 伺服器。**這類程式不加入就不會套用行為規則** |
| `-exceptions 檔案` | 已知誤報清單，做法見下方 |
| `-intel 資料夾` | IP 情資的位置，預設為 `/intel` |
| `-host` | 也監看容器以外的程式（實驗功能） |
| `-state`、`-hold`、`-hold-level`、`-state-group` | 暫停可疑的程式，見[處置與通知](docs/respond.md#選項) |

**例外清單**：將 [exceptions.example.yaml](exceptions.example.yaml) 複製為 `exceptions.yaml` 並修改，讓所有使用者可讀（`chmod 644 exceptions.yaml`），再掛載到容器中：

```yaml
    command: [-alerts-only, -exceptions, /exceptions.yaml]
    volumes: ["./intel:/intel:ro", "./exceptions.yaml:/exceptions.yaml:ro"]
```

**IP 情資**：執行 `python3 intel/update.py` 下載清單，感測器約 15 秒內自動載入。清單的使用條件由各提供者訂定，商業使用前請先確認；清單不隨本專案散布。

**接上日誌系統**：告警輸出到標準輸出，現有的容器日誌收集工具（Fluent Bit、Vector、Grafana Alloy 等）可直接讀取。建議對三種狀況設定通知：超過兩分鐘沒有收到 `stats`、`lost` 增加、`ready` 重複出現。

**停止與移除**：`docker compose down`。感測器不會修改主機或其他容器。啟用暫停功能時，請先執行 `docker exec mini-edr /mini-edr ctl release all`，否則暫停中的程式會維持暫停。

## 已知限制

| 項目 | 說明 |
|---|---|
| 事後處置，不是阻擋 | 告警在動作發生後輸出，暫停也在這之後。已完成的動作不會復原，很快結束的程式來不及暫停 |
| 以服務為中心 | 不是由已知服務啟動的程式，只會觸發 Sigma 規則、IP 情資、脫離容器的規則，以及執行服務寫入的檔案。自行編譯的伺服器需以 `-services` 加入 |
| 需要調整 | 執行時會產生程式檔的服務（部分內容管理系統與開發工具）會出現「中」級告警，需要加入例外 |
| 應用層攻擊 | SQL 注入讀取資料、越權存取等沒有作業系統動作的攻擊看不到 |
| 未連線的 UDP | 只記錄 `connect()` 與 TCP Fast Open。以 `sendto()` 或 `sendmsg()` 直接送出的 UDP 封包（例如部分 DNS 查詢與 UDP 通道）看不到 |
| 憑證檔以檔名辨識 | 應用程式自訂名稱的機密檔不在範圍內 |
| 命令列可能含有密碼 | 輸出不會遮蔽，請限制日誌的存取權限 |
| 啟動前的程序 | 只知道程式名稱與命令列，不知道完整路徑 |
| 事件遺失 | 極大量事件可能造成遺失。實測 70 個漏洞環境時，GitLab 啟動期間遺失 27,145 筆檔案事件（全部約 88 萬筆），其他環境沒有遺失。`lost_by_kind` 出現 `process` 時，程序樹可能不完整，應查明原因並重新啟動 |
| 特殊的檔案操作 | 容器自行建立的 bind mount、超過 48 層的路徑無法正確判斷；PHP 上傳檔存到 volume 時由 EDR-005 而非 EDR-010 告警 |
| 掩蓋程式名稱 | 符號連結、hard link、改名、動態連結器與已開啟的檔案都認得，但仍有漏網的情況：以 `chroot` 變更根目錄後執行自備的工具，只有低級告警或沒有告警；先建立一萬個以上的 hard link，可使較早的名稱被忘記，此時只有建立連結時的告警；以自備的 Python 環境或改寫過的 Python 快取檔（`__pycache__`）執行程式碼，為低至中級告警；以動態連結器加上 `/bin/..` 之類的路徑啟動程式，只有低級告警 |
| 惡意套件 | 套件安裝期間，寫入與執行程式檔的告警大多停用，因為安裝程式本來就會這樣做。保留的規則見[名詞](docs/rules.md#名詞) |
| Kubernetes | 能辨識 containerd 與 CRI-O 的容器 ID，但尚未在 Kubernetes 上測試，也沒有提供 DaemonSet 設定；告警不含 Pod 與 namespace 名稱 |
| 專案狀態 | 早期版本（0.x），由個人維護，不承諾支援時間。正式環境使用前，請先在測試環境評估誤報與負擔 |
| 平台 | 舊核心與 ARM64 以模擬的虛擬機測試，沒有在 ARM64 實體機器或這些發行版的 Docker 上測試。含 Docker 的完整測試在 Docker Desktop（核心 6.18）與 CI 的 Ubuntu 24.04 上執行 |

## 開發與測試

```sh
docker compose build                       # 含 gofmt、go vet 與單元測試
python3 test/e2e.py ../cve-repro-2026      # 端對端測試，約一分鐘
python3 test/respond.py                    # 暫停、通知與放行，約兩分鐘；有其他容器在執行時不會開始
python3 test/update.py                     # 更新、拒絕來源不明的版本與還原，約兩分鐘；需要 Linux 或 WSL
python3 test/kernels.py                    # 13 個發行版核心，約三分鐘；第一次下載約 670 MB
```

端對端測試會攻擊一個真實的漏洞服務，並檢查繞過手法、事件洪水、磁碟寫滿與正常程式。推送到 main、每個 pull request，以及每月一次，由 CI 在真實核心上執行。

| 文件 | 內容 |
|---|---|
| [偵測規則](docs/rules.md) | 29 條行為規則的條件、等級與查證方向 |
| [處置與通知](docs/respond.md) | 暫停、放行、通知與主控台的使用方式、限制與安全性 |
| [更新](docs/update.md) | 安裝新版、驗證來源、新版通知與 IP 情資 |
| [輸出格式](docs/events.md) | 每個 JSON 欄位的意義 |
| [攻擊工具實測](ATTACK-TESTS.md) | 與 Falco、Tracee 的比較：方法、結果與限制 |
| [涵蓋率報告](COVERAGE.md) | 70 個 CVE 的結果與缺口 |
| [貢獻指南](CONTRIBUTING.md)、[安全性政策](SECURITY.md) | 如何修改規則、如何回報漏洞 |

## 授權與致謝

程式碼採用 [MIT 授權](LICENSE)。

- [SigmaHQ](https://github.com/SigmaHQ/sigma) 規則採用 [Detection Rule License 1.1](sigma/LICENSE.Detection.Rules.md)，著作權屬於各規則作者。
- 使用 [cilium/ebpf](https://github.com/cilium/ebpf)（MIT）、[sigmalite](https://github.com/runreveal/sigmalite)（Apache-2.0）、[yaml.v3](https://github.com/yaml/go-yaml)（MIT 與 Apache-2.0）、[golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) 與 Go 標準函式庫（BSD-3-Clause），以及 [libbpf](https://github.com/libbpf/libbpf) 標頭檔（BSD-2-Clause）。授權全文附於映像檔與發行檔的 `LICENSES`。
- 測試使用 Atomic Red Team（MIT）與 Falco event-generator（Apache-2.0），執行時下載，不隨本專案散布。

本專案與 Falco、Tracee、Red Canary 及 SigmaHQ 沒有關係；名稱屬於各自的所有者。

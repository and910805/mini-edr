# 輸出格式

[English](events.en.md)｜[回 README](../README.md)

mini-edr 將每筆紀錄寫成一行 JSON，輸出到標準輸出；警告與錯誤訊息寫到標準錯誤。欄位沒有值時不會出現。

格式版本為 `schema` 1，記載於 `ready` 紀錄。新增欄位不改變版本；欄位改名、移除或改變意義時，版本加一。

## 紀錄種類

| `type` | 何時輸出 | 使用 `-alerts-only` 時 |
|---|---|---|
| `ready` | 感測器開始監看 | 輸出 |
| `exec` | 程式啟動 | |
| `file` | 一般檔案以寫入模式開啟 | |
| `rename` | 檔案或符號連結改名，或建立 hard link | |
| `symlink` | 建立符號連結 | |
| `read` | 憑證檔以讀取模式開啟 | |
| `delete` | 刪除日誌或命令紀錄 | |
| `chmod` | 將檔案設為 setuid，或設為 setgid 且可執行 | |
| `trace` | 取得其他程序記憶體的存取權 | |
| `socket` | 建立 packet socket 或 raw socket | |
| `crash` | 程序因 SIGSEGV 等訊號結束 | |
| `connect` | 對 IP 位址呼叫 `connect()`，不論是否成功 | |
| `alert` | 規則成立。包含觸發它的事件的所有欄位 | 輸出 |
| `response` | 暫停、放行或終止程式，或記住、移除誤報。只在使用 `-state` 時出現 | 輸出 |
| `stats` | 每分鐘、發現事件遺失時，以及結束時 | 輸出 |

## 共同欄位

| 欄位 | 說明 |
|---|---|
| `type` | 紀錄種類 |
| `time` | 事件發生的時間（UTC），取自核心，不是輸出的時間 |
| `host` | 主機名稱；設有環境變數 `NODE_NAME` 時使用該值 |

## 程序欄位

`ready` 與 `stats` 以外的紀錄都有。

| 欄位 | 說明 |
|---|---|
| `container`、`container_id` | 容器 ID 的前 12 碼與完整 64 碼。容器以外的程序沒有此欄位 |
| `pid`、`ppid` | 主機上的 PID，不是容器內的 |
| `process_id`、`parent_process_id` | 由 PID 與建立時間組成，PID 重複使用時仍可區分。串接同一程序的紀錄時請用此欄位 |
| `uid` | 使用者 ID，以主機的角度 |
| `chain` | 同一容器內的啟動關係，由舊到新，最多 8 層，例如 `node > sh > id` |
| `exe` | 程式的路徑。感測器啟動前就在執行的程序，只有程式名稱 |
| `link` | 啟動時所用的名稱與程式的真實名稱不同時，所用的名稱，例如以 `/tmp/x` 啟動 `/bin/sh`；此時 `exe`（或 `script`）是真實路徑 |
| `script` | 執行的是腳本時，腳本的路徑；此時 `exe` 是直譯器 |
| `args` | 命令列參數，最多 2,048 位元組 |
| `args_truncated` | 命令列超過上限，`args` 不完整 |
| `shortened` | 整筆紀錄過長，部分文字已截短，使每行不超過 Docker 日誌的 16 KiB 上限 |

## 各事件的欄位

| 種類 | 欄位 | 說明 |
|---|---|---|
| `exec` | `cwd` | 工作目錄 |
| `file` | `path`、`created`、`emptied` | 檔案路徑；`created` 表示檔案是這次新建的（在 RHEL 8.10 的核心上，也可能是原本就存在的空檔案），`emptied` 表示既有內容被清空 |
| `rename` | `from`、`path` | 原路徑與新路徑。改名前就會記錄，因此也包含失敗的操作 |
| `symlink` | `from`、`path` | 連結指向的位置，以及連結本身的路徑。建立前就會記錄 |
| `read`、`delete` | `path` | 檔案路徑 |
| `chmod` | `path`、`mode` | 檔案路徑與新的權限，例如 `4755` |
| `trace` | `target_pid` | 被存取的程序，主機上的 PID |
| `socket` | `proto` | `packet`，或 `raw:<通訊協定編號>` |
| `crash` | `signal` | 例如 `SIGSEGV` |
| `connect` | `dest`、`proto` | 位址與埠；`tcp` 或 `udp` |

路徑以容器的根目錄起算，程序以 `chroot` 變更根目錄後也一樣。路徑超過約 1,024 位元組或 48 層時，`path` 不會出現；`cwd` 相同。

## 告警欄位

| 欄位 | 說明 |
|---|---|
| `alert_id` | 告警編號。使用 `-state` 時，重新啟動後也不會重複；不使用時從 1 開始 |
| `rule` | `EDR-001` 至 `EDR-029`，或 `sigma:<規則 ID>` |
| `severity` | `critical`、`high`、`medium`、`low`、`informational` |
| `reason` | 說明，或 Sigma 規則的標題 |
| `attack` | MITRE ATT&CK 技術編號 |
| `parent_args` | `chain` 中前一個程式的命令列 |
| `rule_author`、`rule_url` | Sigma 規則的作者與連結；情資告警的 `rule_url` 為清單來源 |

```json
{"type":"alert","time":"2026-12-22T17:46:12.478351Z","host":"web1","rule":"EDR-003","severity":"high","reason":"node ran the discovery command id through a shell","attack":["T1033"],"container":"b729404ef2f2","container_id":"b729404ef2f2…","pid":3292,"process_id":"3292-55956389944763","ppid":3291,"parent_process_id":"3291-55956388561604","uid":0,"chain":"node > sh > id","exe":"/usr/bin/id","args":["id"],"cwd":"/app","parent_args":["/bin/sh","-c","id"]}
```

## response

見[處置與通知](respond.md)。

| 欄位 | 說明 |
|---|---|
| `action` | `paused` 已暫停、`released` 已放行、`killed` 已終止、`ended` 自行結束、`resumed` 被其他程式恢復後再次暫停、`skipped` 沒有暫停（對象是服務本身，或已經結束）、`failed` 無法暫停、`allowed` 記住誤報、`forgotten` 移除誤報 |
| `hold` | 暫停的編號 |
| `alert_id` | 相關的告警 |
| `scope` | `program` 或 `container` |
| `by` | 觸發暫停的規則；由你決定時為 `user` |
| `processes_held` | 暫停的程序數 |
| `message` | 說明 |

## ready

| 欄位 | 說明 |
|---|---|
| `schema`、`version`、`kernel` | 格式版本、程式版本、核心版本 |
| `sigma_rules`、`sigma_skipped`、`sigma_commit` | 使用的 Sigma 規則數、未使用的規則與原因、規則版本 |
| `intel_entries` | 情資清單的筆數 |
| `exceptions` | 例外的筆數 |
| `services` | 以 `-services` 加入的服務名稱 |
| `disabled` | 此核心無法提供的事件。沒有此欄位表示全部可用 |

## stats

數字都從啟動時累計。

| 欄位 | 說明 |
|---|---|
| `events` | 從核心收到的事件數 |
| `lost`、`lost_by_kind` | 因緩衝區已滿而遺失的事件數，以及依 `process`、`file`、`connect` 的分類 |
| `alerts` | 輸出的告警數 |
| `suppressed` | 因例外清單而未輸出的告警數 |
| `repeated` | 因重複而未輸出的告警數 |
| `rate_limited` | 同一容器的同類告警一分鐘內超過 100 筆，因而未輸出的數量 |
| `skipped_by_kernel` | 同一個 eBPF 程式在該 CPU 上尚未結束，核心因此略過的次數。發生在事件處理被中斷時，通常為零 |
| `processes` | 目前追蹤的程序數 |
| `uptime_s` | 執行秒數 |
| `intel_entries` | 目前使用的情資清單筆數，清單更新後會改變 |

緩衝區累積超過八分之一時，每個容器每秒最多送出 2,000 次程式啟動與 2,000 個其他事件，其餘計為遺失。單一容器製造的大量事件因此不會影響其他容器。

`lost_by_kind` 出現 `process` 時應視為異常：程序樹可能不完整，也可能有人刻意淹沒感測器。查明原因後請重新啟動感測器。

## 建議監控的狀況

- 超過兩分鐘沒有收到 `stats`：感測器已停止。
- `lost` 或 `rate_limited` 增加：有事件沒有檢查到，或有告警沒有輸出。
- `ready` 重複出現：感測器重新啟動過。

## 注意

- `args`、`path` 與 `chain` 的內容可由攻擊者決定，可能含有控制字元。JSON 會將它們轉為 `\u001b` 等形式；在終端機顯示前請先過濾，如 [alerts.jq](alerts.jq)。
- `args` 可能含有密碼或權杖，請限制輸出的存取權限。

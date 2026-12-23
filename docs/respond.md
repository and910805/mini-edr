# 處置與通知

[English](respond.en.md)｜[回 README](../README.md)

告警只說明發生了什麼。這一頁說明如何在告警出現時先**暫停**可疑的程式、**通知**你，再由你決定**放行**或**終止**；確認是誤報時，也可以讓同樣的告警不再出現。

這些功能預設關閉。不啟用時，mini-edr 只觀察，不影響任何程式。

![主控台：一個服務經由 shell 執行 whoami，已暫停並等待決定](console-zh.jpg)

## 啟用

```sh
docker compose -f compose.yaml -f compose.respond.yaml up -d
docker compose -f compose.yaml -f compose.respond.yaml logs console   # 顯示主控台的網址，內含金鑰
```

只能從同一台電腦開啟主控台。要從其他電腦使用，請以 SSH 轉送連接埠：`ssh -L 8470:127.0.0.1:8470 主機`，再開啟同一個網址。

[`compose.respond.yaml`](../compose.respond.yaml) 啟動兩個容器：

| 容器 | 權限 | 網路 |
|---|---|---|
| 感測器 | 除了 `BPF` 與 `PERFMON`，另需 `KILL`，用來暫停其他使用者的程式 | 無 |
| 主控台 | 無，以一般使用者執行 | 用於主控台、通知，以及[查詢新版](update.md#新版通知) |

兩者只透過一個 socket 溝通，因此有網路的部分沒有權限，有權限的部分沒有網路。

`compose.yaml` 的 `command` 會被 `compose.respond.yaml` 取代。如果你加過 `-exceptions` 或 `-services` 等選項，請在後者也加入。

**AppArmor 與 SELinux**：主機啟用時，可能禁止感測器暫停其他容器的程式，例如使用不同 AppArmor 設定檔的容器。此時會出現 `failed` 紀錄與「暫停失敗」通知，內容含 `AppArmor or SELinux on this host forbids it`，偵測不受影響。解決方式是在 `compose.respond.yaml` 的 `mini-edr` 加入 `security_opt: ["apparmor=unconfined"]`（SELinux 為 `label=disable`），代價是感測器少一層限制。這種情況依兩者的規則推斷，沒有實際測試。

## 暫停的範圍

| 設定 | 暫停的對象 | 影響 |
|---|---|---|
| `-hold=program`（建議） | 服務啟動的可疑程式，以及它啟動的所有程式 | 服務本身繼續運作 |
| `-hold=container` | 整個容器 | 服務停止回應，直到你決定 |
| 不加 `-hold` | 不自動暫停；仍可從主控台或命令列手動暫停 | — |

預設由 `high` 以上的告警觸發。`-hold-level=medium` 會包含 `medium`，正常程式被暫停的機會也較高，請先觀察一段時間再使用。

暫停使用作業系統的停止訊號（`SIGSTOP`）。程式留在記憶體中，放行後從原處繼續，不會遺失資料。

**這是事後的處置，不是事前的阻擋：**

- 告警在動作發生後才出現，已經完成的動作（例如寫入的檔案、送出的資料）不會復原。
- 很快就結束的程式來不及暫停；但啟動它的 shell 通常還在，會一起暫停。來不及時，處置紀錄會顯示「沒有暫停」。
- 如果告警的對象是**服務本身**，例如網頁程式直接寫入後門，`-hold=program` 不會暫停它，因為那會中斷所有使用者的連線。處置紀錄會說明，你可以從告警選擇暫停整個容器。
- 服務若正在等待被暫停的程式，該項要求會一直等待，直到你決定。
- 暫停整個容器時，健康檢查會失敗。設定了自動重啟的平台可能會重啟容器，暫停中的程式也就跟著消失。
- 只暫停容器中的程式，即使使用 `-host` 也一樣。

同一使用者的其他程式可以恢復被暫停的程式。感測器每半秒檢查一次，發現後會再次暫停，並在第一次發生時通知你。

## 決定

| 按鈕 | 結果 |
|---|---|
| **放行** | 程式繼續執行。下次出現同樣的行為，仍會告警並暫停 |
| **是誤報：放行，以後不再告警** | 程式繼續執行，並記住這種告警 |
| **終止** | 結束程式（`SIGKILL`）。它留下的檔案不會刪除 |

### 記住誤報

記住的是「哪條規則、經由什麼啟動關係、執行什麼命令」，檔案與連線另含路徑與位址。全部相同才不再告警；攻擊者以其他命令觸發同一條規則時，仍會告警。

勾選**類似的也算**時，不比較命令的參數；檔案則包含同一資料夾中副檔名相同的檔案。適合檔名或參數每次不同的工作，但範圍較大，請確認後再使用。

已記住的項目列在主控台下方，可隨時移除。它們適用於所有容器。需要更細的條件時，請改用 [exceptions.example.yaml](../exceptions.example.yaml)。

## 通知

在專案資料夾建立 `.env`，設定接收通知的網址（webhook），再重新執行啟用的命令：

```sh
MINI_EDR_WEBHOOK=https://hooks.slack.com/services/…
MINI_EDR_LANG=zh
```

| 接收端 | 網址 | 格式 |
|---|---|---|
| Slack | `https://hooks.slack.com/services/…` | 自動辨識 |
| Discord | `https://discord.com/api/webhooks/…` | 自動辨識 |
| Telegram | `https://api.telegram.org/bot<權杖>/sendMessage?chat_id=<對話>` | 自動辨識 |
| 其他 | 任何接受 JSON 的網址 | `text`、`url` 與 `alerts` |

格式依各服務公開的文件撰寫，並以本機的接收程式測試，**沒有實際送到 Slack、Discord 或 Telegram**。v0.3.0 的映像檔缺少 CA 憑證，無法送到 `https` 網址；v0.4.0 已修正。

- 通知 `high` 以上的告警，以及自動暫停、沒有暫停與再次暫停。可用 `-notify-level` 調整等級。
- 兩秒內的告警合併成一則，兩則之間至少間隔十秒。
- 送出失敗時重試，共五次；仍然失敗就捨棄，並記錄在主控台的日誌中。
- **通知不含命令列**，因為其中可能有密碼。但含有主機名稱、容器 ID、程式名稱與告警說明。
- 主控台重新啟動後，會從上次通知到的位置繼續。

主控台開啟時，也可以按「開啟桌面通知」，由瀏覽器顯示通知。

## 命令列

不使用主控台時，可以直接在感測器中決定：

```sh
docker exec mini-edr /mini-edr ctl status
```

| 命令 | 說明 |
|---|---|
| `status` | 暫停中的程式，以及記住的誤報 |
| `release 編號` | 放行。加上 `-allow` 表示是誤報，`-similar` 表示類似的也算，`-why "原因"` 記錄原因 |
| `release all` | 全部放行 |
| `kill 編號` | 終止 |
| `pause 告警編號` | 暫停告警的對象。加上 `-container` 表示整個容器 |
| `pause 容器ID` | 暫停整個容器，ID 至少 4 碼 |
| `allow 告警編號` | 告警是誤報，選項同 `release` |
| `forget 編號` | 移除記住的誤報 |
| `watch` | 持續輸出告警與處置，每行一筆 JSON |

告警編號是輸出中的 `alert_id`。

## 感測器停止時

暫停中的程式**會維持暫停**，感測器停止時會提醒。以相同的狀態資料夾重新啟動後，可以繼續決定。

要停用這項功能，請先執行 `ctl release all`，再移除容器。如果感測器已經移除，重新啟動受影響的容器即可。

狀態資料夾（`-state`）的內容：

| 檔案 | 內容 |
|---|---|
| `holds.json` | 暫停中的程式 |
| `allowed.json` | 記住的誤報 |
| `numbers` | 用過的告警編號，避免重複 |
| `control.sock` | 主控台與 `ctl` 使用的 socket |

`holds.json` 與 `allowed.json` 含有命令列，只有 root 可以讀取。

## 安全性

- **能開啟 socket 或持有金鑰的人，可以暫停、終止容器中的程式，也可以讓告警不再出現。** 請比照管理者權限保護。
- 主控台預設只接受來自同一台電腦的連線，而且沒有加密。不要直接對外開放；需要時使用 SSH 轉送，或放在提供 TLS 與登入的反向代理後方，並以 `-url` 設定對外的網址。
- 金鑰在第一次啟動時隨機產生，保存在主控台的 volume 中，並出現在它的日誌裡。要更換金鑰，請刪除該 volume 後重新啟動。
- 程式名稱、路徑與命令列由攻擊者決定。主控台一律當作文字顯示，並以 Content-Security-Policy 禁止執行其他程式碼。
- 攻擊者可以故意觸發告警，使自己啟動的程式被暫停。使用 `-hold=container` 時，這等於能讓服務停止，因此只建議用在寧可中斷也不能外洩的服務。

## 選項

感測器：

| 選項 | 說明 |
|---|---|
| `-state 資料夾` | 保存決定，並建立 socket。以下選項都需要它 |
| `-hold program\|container` | 自動暫停的對象 |
| `-hold-level high\|medium` | 自動暫停的最低等級，預設 `high` |
| `-state-group 編號` | 可以使用 socket 的群組 |

主控台（`mini-edr console`）：

| 選項 | 說明 |
|---|---|
| `-listen 位址` | 預設 `:8470` |
| `-url 網址` | 你開啟主控台所用的網址，用於通知中的連結 |
| `-notify-level low\|medium\|high` | 通知的最低等級，預設 `high` |
| `-webhook-format 格式` | `json`、`slack`、`discord` 或 `telegram`；預設依網址判斷 |
| `-lang en\|zh` | 通知的語言，也可用 `MINI_EDR_LANG` 設定 |
| `-update-check=false` | 不向 GitHub 查詢新版，也可用 `MINI_EDR_UPDATE_CHECK=false` 設定，見[更新](update.md#新版通知) |
| `-state`、`-data` | 感測器的狀態資料夾，以及主控台自己的資料夾 |

不使用 Docker 時，以同一個執行檔啟動兩者：

```sh
mkdir -p /var/lib/mini-edr/state /var/lib/mini-edr/console
./mini-edr -alerts-only -state /var/lib/mini-edr/state -hold=program
./mini-edr console -listen 127.0.0.1:8470 -state /var/lib/mini-edr/state -data /var/lib/mini-edr/console
```

## 測試

`python3 test/respond.py` 以真實的攻擊檢查上述行為：以程式持續寫入的檔案判斷它是否真的停止、放行後是否繼續，以及服務是否不受影響。它會暫停任何容器中看似攻擊的程式，因此有其他容器在執行時不會開始。

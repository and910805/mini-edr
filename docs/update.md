# 更新

[English](update.en.md)｜[回 README](../README.md)

mini-edr **不會自己更新**。它會告訴你有新版，由你決定何時安裝。

感測器能讀取核心事件，啟用處置功能後還能終止其他程式。如果它會自動安裝新版，盜用發布帳號的人就能控制每一台主機；而且在容器中更新自己需要 Docker socket，幾乎等於主機的 root 權限。

| 項目 | 如何得知 | 如何更新 |
|---|---|---|
| 程式與偵測規則 | 主控台與通知，或 `./update.sh --check` | `./update.sh` |
| IP 情資 | `stats` 的 `intel_entries` | `python3 intel/update.py`，之後自動載入 |

## 安裝新版

在以 `git clone` 取得的 mini-edr 資料夾執行，需要 `git`、`curl` 與使用 Docker 的權限：

```sh
./update.sh             # 安裝最新版；已是最新版時不做任何事。首次安裝也用這個命令
./update.sh --check     # 只查詢。有新版時結束代碼為 10，沒有時為 0
./update.sh 0.4.0       # 安裝指定的版本
```

指令稿依序執行：

1. 取得新版的檔案與現成的映像檔，不需在主機上建置。
2. **驗證來源**：以 [cosign](https://github.com/sigstore/cosign) 確認映像檔由本專案的發布流程建置，而且與檔案來自同一個提交。無法證明時停止，不變更任何東西。第一次會下載 cosign 的映像檔（68 MB，版本固定）。
3. 更新資料夾中的檔案。**你對 `compose.yaml` 等設定檔的修改會保留**；與新版衝突時停止並還原。
4. 將映像檔寫入 `.env` 的 `MINI_EDR_IMAGE`，再重新啟動感測器與主控台。`.env` 的其他內容不變。
5. 確認新版已開始監看，而且沒有反覆重新啟動。**失敗時還原檔案並啟動舊版**，結束代碼為 1。

更新前請留意：

- **較早的告警會消失**。更新會更換容器，`docker logs` 與主控台中原有的告警隨之刪除。沒有日誌收集工具時，請先保存：`docker logs mini-edr > alerts.jsonl`。
- 感測器會停止數秒，這段期間的動作不會被記錄。暫停中的程式維持暫停，新版啟動後可以繼續決定。
- **改過程式或偵測規則時不能使用**，因為現成的映像檔不含你的修改；指令稿會停止並說明。請自行建置：從 `.env` 刪除 `MINI_EDR_IMAGE`，再執行 `git fetch --tags && git checkout -m v0.4.0 && VERSION=0.4.0 docker compose up -d --build`。
- v0.4.0 之前的版本沒有這個指令稿，請先依 [v0.4.0 的發布說明](https://github.com/and910805/mini-edr/releases/tag/v0.4.0)升級一次。以 `docker run` 或執行檔啟動時不適用。

### 驗證能證明什麼

它能證明映像檔由 GitHub 從公開的原始碼建置，中途沒有被替換。**它不能證明原始碼沒有問題**：如果專案的帳號被盜，惡意版本也能通過驗證。因此安裝前請先看發布說明。

只想驗證而不安裝：`./update.sh --verify 0.4.0`。

### 自動安裝

如果你接受上述風險，可以把指令稿加入排程，例如每週一凌晨四點：

```
0 4 * * 1  cd /opt/mini-edr && docker logs mini-edr > "$HOME/mini-edr-alerts.jsonl"; ./update.sh >> "$HOME/mini-edr-update.log" 2>&1
```

請加入資料夾擁有者的排程（`crontab -e`），該使用者也必須能使用 Docker。失敗的原因只會出現在這個日誌檔中。這個範例每次會覆寫上次保存的告警。

## 新版通知

使用[主控台](respond.md)時，它在啟動時與之後每天向 GitHub 查詢一次。有新版時顯示在頁面上方；設定了通知網址時，每個新版通知一次。

- 只有主控台會連線，感測器沒有網路。
- 查詢內容只有「最新版本是哪一個」，不含目前的版本或主機資訊。GitHub 會看到你的 IP 位址。
- 要關閉時，在 `.env` 加入 `MINI_EDR_UPDATE_CHECK=false`，再重新執行啟動主控台的命令。
- 以 `docker compose up -d --build` 自行建置時，版本為 `dev`，無法比較，因此**不查詢也不通知**。執行一次 `./update.sh` 換成正式版，或在建置時指定 `VERSION`。

## IP 情資

```sh
python3 intel/update.py
```

感測器每 5 秒檢查 `intel` 資料夾。檔案變更並穩定後，約 15 秒內開始使用新清單，不需重新啟動。清單有錯誤時繼續使用舊的，並在日誌中說明原因；感測器重新啟動時，則略過有錯誤的檔案。以 `docker logs mini-edr 2>&1 | grep 'IP lists'` 查看。

建議每天更新一次：

```
17 5 * * *  cd /opt/mini-edr && python3 intel/update.py
```

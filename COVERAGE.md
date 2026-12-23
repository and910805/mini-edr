# 偵測涵蓋率

**中文**｜[English](COVERAGE.en.md)｜[回 README](README.md)

以 [cve-repro-2026](https://github.com/and910805/cve-repro-2026) 的 70 個 CVE lab 測量 mini-edr 看得到什麼。2026-12-23 以 v0.1.0 測量，由 `test/coverage.py` 產生。

## 方法

每支 PoC 對漏洞版與修補版送出相同的輸入。**只在漏洞版出現的告警與事件，才算是漏洞造成的。** 每組跑兩次，兩次都出現才列入。lab 的程式沒有修改。

- 兩版在同一個容器的 lab：同一支 PoC 跑兩種組合，一種兩邊都是漏洞版，一種兩邊都是修補版，再比較兩者。
- 兩版各有容器的 lab：執行 lab 原本的腳本，比較兩個容器。
- PyJWT 例外：產生測試 token 需要漏洞版，因此在同一個容器內依程式路徑區分兩版。
- Gitea 的官方修補擋不住攻擊，對照組是關閉該功能的設定。

70 個 lab 中有 14 個留作驗收：依 CVE 編號的雜湊值從每個類別抽約五分之一，只公布告警數量，寫規則時不看內容。以下表格只列其餘 56 個。

## 結果

| 類別 | 高度告警 | 只有線索 | 有事件、沒告警 | 看不到 | 合計 |
|---|---:|---:|---:|---:|---:|
| 注入與程式碼執行 | 4 | 5 | 1 | 9 | 19 |
| 記憶體安全 | 1 | 1 | 0 | 6 | 8 |
| 存取控制與授權 | 0 | 1 | 1 | 10 | 12 |
| SSRF 與輸入導向 | 3 | 0 | 2 | 4 | 9 |
| 資源耗盡 | 0 | 1 | 0 | 4 | 5 |
| 加密與憑證驗證 | 0 | 0 | 0 | 3 | 3 |
| **合計** | **8** | **8** | **4** | **36** | **56** |

留作驗收、未看過內容的 14 個：高度告警 1，只有線索 3，沒有告警 10。

「線索」是中、低等級的告警。

遺失事件的 lab：GitLab（27,145）。只有檔案事件，發生在服務第一次啟動、大量寫入檔案時；其他 lab 沒有遺失。

**高度告警有一部分取決於 PoC 執行的指令。** 8 個高度告警中，2 個（React2Shell、cyclonedx-npm）只觸發 EDR-003，也就是因為 PoC 執行了 `id` 之類的查詢指令。攻擊者改用其他指令時，可能只剩線索。

## 缺口

沒有告警的 40 個 lab，需要什麼才看得到：

| 需要 | lab 數 | 原因 | Lab |
|---|---:|---|---|
| 讀取檔案 | 4 | PoC 讀取 lab 自備的假機密檔；EDR-012 只認得真實的憑證檔名 | lxml、Spring Web Services、GitLab、h3 |
| 程式崩潰 | 4 | 程式沒有因訊號結束，EDR-011 看不到 | Oj、Ruby json、ujson、dr_libs |
| 資源用量 | 4 | CPU 或記憶體用量異常，目前不收 | Pillow、Addressable、node-tar、urllib3 |
| 需要基準 | 1 | 服務連到本機的其他服務；要先知道哪些連線屬於正常，才能判斷 | css_parser |
| 需要基準 | 1 | 服務覆寫自己的設定檔；要先知道哪些寫入屬於正常，才能判斷 | unzipper |
| 看不到 | 2 | 記憶體內容或計算結果錯誤，程式照常執行 | Java4Shell、CImg |
| 應用程式日誌 | 24 | 攻擊與正常請求在作業系統層沒有差別，要靠應用程式或資料庫的日誌 | Handlebars、i18next-http-middleware、GraphQL Tools、Jellystat、Django、mysql2、mongoose、PyMongo、Gitea、ConvertX、Hono、Pydantic AI、n8n、Strawberry、Fluentd、Symfony Routing、Cedar for Express、LubeLogger、MCP Ruby SDK、Tornado、React Router、PyJWT、Authlib、LightSaml |

## 誤報

修補版也出現的高度告警，與漏洞無關：

| Lab | 規則 | 種類數 | 例子 |
|---|---|---:|---|
| virtualenv | EDR-027 | 1 | `bash --norc --noprofile -i` |

## 各 lab

| CWE | Lab | 結果 | 告警規則或缺口 |
|---|---|---|---|
| CWE-78 | cyclonedx-npm（CVE-2026-55849） | 高度告警 | EDR-003 |
| CWE-78 | shell-quote（CVE-2026-102422） | 只有線索 | EDR-001、EDR-003、Sigma：Local System Accounts Discovery Attempt - Linux |
| CWE-78 | virtualenv（CVE-2026-113725） | 只有線索 | EDR-007 |
| CWE-88 | GitPython（CVE-2026-78676） | 高度告警 | EDR-006 |
| CWE-88 | NLTK（CVE-2026-79675） | 只有線索 | EDR-013 |
| CWE-88 | simple-git（CVE-2026-134815） | 高度告警 | EDR-003、EDR-013 |
| CWE-89 | Django（CVE-2026-132092） | 看不到 | 應用程式日誌 |
| CWE-89 | Jellystat（CVE-2026-41167） | 有事件、沒告警 | 應用程式日誌 |
| CWE-89 | mysql2（CVE-2026-139877） | 看不到 | 應用程式日誌 |
| CWE-94 | Handlebars（CVE-2026-106446） | 看不到 | 應用程式日誌 |
| CWE-94 | binary-parser（CVE-2026-134814） | 只有線索 | EDR-007 |
| CWE-94 | jmespath.php（CVE-2026-54133） | 只有線索 | EDR-001、EDR-003、EDR-005、EDR-007、Sigma：Local System Accounts Discovery Attempt - Linux |
| CWE-502 | React2Shell（CVE-2026-126187） | 高度告警 | EDR-003 |
| CWE-611 | Spring Web Services（CVE-2026-40998） | 看不到 | 讀取檔案 |
| CWE-611 | lxml（CVE-2026-41066） | 看不到 | 讀取檔案 |
| CWE-943 | PyMongo（CVE-2026-88029） | 看不到 | 應用程式日誌 |
| CWE-943 | mongoose（CVE-2026-125120） | 看不到 | 應用程式日誌 |
| CWE-1321 | GraphQL Tools（CVE-2026-104852） | 看不到 | 應用程式日誌 |
| CWE-1321 | i18next-http-middleware（CVE-2026-48714） | 看不到 | 應用程式日誌 |
| CWE-122 | Pillow（TIFF）（CVE-2026-112393） | 只有線索 | EDR-011 |
| CWE-122 | dr_libs（CVE-2026-29022） | 看不到 | 程式崩潰 |
| CWE-190 | CImg（CVE-2026-42144） | 看不到 | 看不到 |
| CWE-190 | ujson（CVE-2026-32875） | 看不到 | 程式崩潰 |
| CWE-416 | Oj（CVE-2026-54897） | 看不到 | 程式崩潰 |
| CWE-416 | PHP2Shell（CVE-2026-109618） | 高度告警 | EDR-003、EDR-011 |
| CWE-787 | Java4Shell（CVE-2026-114938） | 看不到 | 看不到 |
| CWE-787 | Ruby json（CVE-2026-141523） | 看不到 | 程式崩潰 |
| CWE-284 | Gitea（CVE-2026-20896） | 看不到 | 應用程式日誌 |
| CWE-284 | vm2（CVE-2026-92957） | 只有線索 | EDR-001、EDR-002、EDR-003、Sigma：Local System Accounts Discovery Attempt - Linux |
| CWE-306 | Fluentd（CVE-2026-44025） | 看不到 | 應用程式日誌 |
| CWE-306 | Strawberry（CVE-2026-35523） | 看不到 | 應用程式日誌 |
| CWE-306 | n8n（CVE-2026-65014） | 看不到 | 應用程式日誌 |
| CWE-352 | ConvertX（CVE-2026-59977） | 看不到 | 應用程式日誌 |
| CWE-352 | Hono（CVE-2026-126355） | 看不到 | 應用程式日誌 |
| CWE-352 | Pydantic AI（CVE-2026-107295） | 有事件、沒告警 | 應用程式日誌 |
| CWE-639 | LubeLogger（CVE-2026-62277） | 看不到 | 應用程式日誌 |
| CWE-639 | MCP Ruby SDK（CVE-2026-33946） | 看不到 | 應用程式日誌 |
| CWE-863 | Cedar for Express（CVE-2026-49473） | 看不到 | 應用程式日誌 |
| CWE-863 | Symfony Routing（CVE-2026-118516） | 看不到 | 應用程式日誌 |
| CWE-22 | GitLab（CVE-2026-85706） | 看不到 | 讀取檔案 |
| CWE-22 | h3（CVE-2026-86253） | 看不到 | 讀取檔案 |
| CWE-22 | unzipper（CVE-2026-59972） | 有事件、沒告警 | 需要基準 |
| CWE-434 | CodeIgniter 4（CVE-2026-48062） | 高度告警 | EDR-010 |
| CWE-434 | Vvveb（CVE-2026-41938） | 高度告警 | EDR-010 |
| CWE-601 | React Router（CVE-2026-139997） | 看不到 | 應用程式日誌 |
| CWE-601 | Tornado（CVE-2026-116578） | 看不到 | 應用程式日誌 |
| CWE-918 | Crawl4AI（CVE-2026-53754） | 高度告警 | EDR-014 |
| CWE-918 | css_parser（CVE-2026-53727） | 有事件、沒告警 | 需要基準 |
| CWE-770 | node-tar（CVE-2026-59873） | 看不到 | 資源用量 |
| CWE-770 | urllib3（CVE-2026-97689） | 看不到 | 資源用量 |
| CWE-770 | ws（CVE-2026-140009） | 只有線索 | EDR-011 |
| CWE-1333 | Addressable（CVE-2026-35611） | 看不到 | 資源用量 |
| CWE-1333 | Pillow（CVE-2026-112901） | 看不到 | 資源用量 |
| CWE-347 | Authlib（CVE-2026-96760） | 看不到 | 應用程式日誌 |
| CWE-347 | LightSaml（CVE-2026-63182） | 看不到 | 應用程式日誌 |
| CWE-347 | PyJWT（CVE-2026-102268） | 看不到 | 應用程式日誌 |

## 限制

- PoC 都是無害的，多半只執行 `id` 或寫一個標記檔。真實攻擊的後續行為較多，也較容易留下痕跡；同一個漏洞換一種用法，結果可能不同。
- 「缺口」由人工依 PoC 的行為判斷，不是測量結果。補上事件後要重新測量才能確認。
- lab 大多是最小的測試程式，不是完整的產品，誤報數量不能代表正式環境。
- 只在 Docker Desktop（WSL2）上測量。

## 重新測量

```sh
python3 test/coverage.py run            # 尚未測量的 lab；指定名稱可重測
python3 test/coverage.py report         # 更新本頁
```

需要先取得 cve-repro-2026，並放在本資料夾旁邊，或以 `--labs` 指定位置。React2Shell 與 PHP2Shell 要先執行各自的 `fetch.sh`。

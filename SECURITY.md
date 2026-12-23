# Security policy

## 回報漏洞

請透過 GitHub 的私密回報功能（本儲存庫的 **Security → Report a vulnerability**），不要建立公開的 issue。請附上版本（`mini-edr -version`）、核心版本與重現步驟。

下列情況屬於安全性問題：

- 受監看的容器能使感測器停止或崩潰，或在感測器中執行程式碼。
- 受監看的容器能使程序事件遺失，而 `stats` 沒有顯示。
- 本專案聲明可偵測的手法，只要稍加變化就不會觸發告警。
- 沒有金鑰的人能使用主控台，或受監看的容器能存取控制用的 socket、放行自己的程式、暫停其他容器。
- 告警中的文字（命令列、檔名）能在主控台執行程式碼。
- `update.sh` 會安裝不是由本專案的發布流程建置的映像檔，或與映像檔不同提交的檔案。

[README 的已知限制](README.md#已知限制)不屬於漏洞，但歡迎以一般 issue 討論改善方式。

這是個人維護的專案，會盡力處理，但不承諾回應時間。只有最新版本會收到修正。

## Reporting a vulnerability

Please use GitHub's private reporting (**Security → Report a vulnerability** in this repository) instead of a public issue. Include the version (`mini-edr -version`), the kernel version and the steps to reproduce.

These are security problems:

- A watched container can stop or crash the sensor, or run code in it.
- A watched container can make process events disappear without `stats` showing it.
- A simple variation of a technique that this project says it detects goes unnoticed.
- Somebody without the key can use the console, or a watched container can reach the control socket, release its own programs or pause other containers.
- Text in alerts (command lines, file names) can run code in the console.
- `update.sh` installs an image that the release workflow of this project did not build, or files from another commit than the image.

The [known limits in the README](README.en.md#known-limits) are not vulnerabilities; ideas for them are welcome as normal issues.

One person maintains this project. Reports are handled as time allows, without a promised response time. Only the latest version receives fixes.

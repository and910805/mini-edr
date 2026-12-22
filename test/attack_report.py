#!/usr/bin/env python3
"""Write ATTACK-TESTS.md, ATTACK-TESTS.en.md and docs/attack-tests.json from the results of attack_tools.py and bench.py.

Usage: python3 test/attack_report.py

The held-out half of Atomic Red Team appears only as numbers.
"""
import collections, json
import attack_tools as t
from attack_tools import FALCO_ALL, FALCO_DEFAULT, MINI, TRACEE

ORDER = [MINI, FALCO_ALL, FALCO_DEFAULT, TRACEE]
NAMES = {"zh": {MINI: "mini-edr", FALCO_ALL: "Falco，全部規則", FALCO_DEFAULT: "Falco，預設規則", TRACEE: "Tracee"},
         "en": {MINI: "mini-edr", FALCO_ALL: "Falco, all rules", FALCO_DEFAULT: "Falco, default rules", TRACEE: "Tracee"}}
# Normal programs of the unseen set that are no services for mini-edr, see reService in rules.go.
OTHER = ["NATS", "Traefik", "Mosquitto", "Prometheus", "InfluxDB", "Vault", "cargo"]
MARK = {"high": "●", "medium": "◐", "low": "○", "event": "·", "none": ""}


def hits(tests, view, key=lambda b: b["level"] in ("high", "medium")):
    return sum(key(r["by"][view]) for r in tests)


def percent(n, total):
    return f"{n / total:.0%}"


def table(head, rows):
    align = [":---" if i == 0 else "---:" for i in range(len(head))]
    return "\n".join("| " + " | ".join(map(str, row)) + " |" for row in [head, align, *rows])


def collect():
    data = {tool: t.judge(tool) for tool in ("falco", "atomic", "normal", "unseen")}
    ran = {tool: [r for r in out if r["ran"]] for tool, (_, out, _) in data.items()}
    groups = {k.split(",")[0] if "," not in k else "new": [r for r in v if r["ran"]] for k, v in t.parts(data["atomic"][1]).items()}
    sets = {"held_out": groups["held out"], "held_out_new_technique": groups["new"], "shown": groups["shown"], "event_generator": ran["falco"],
            "normal_unseen": ran["unseen"], "normal_seen": ran["normal"]}
    p = t.parts(data["atomic"][1])
    summary = {"date": max(d["date"] for d, _, _ in data.values()), "tests": {k: len(v) for k, v in sets.items()},
               "available": {"held_out": len(p["held out"]), "shown": len(p["shown"]), "event_generator": len(data["falco"][1])},
               "medium_or_high_with_all_rules": {v: {k: hits(sets[k], v, lambda b: b["any"]) for k in ("held_out", "shown", "event_generator")} for v in ORDER},
               "medium_or_high": {v: {k: hits(s, v) for k, s in sets.items()} for v in ORDER},
               "high": {v: {k: hits(s, v, lambda b: b["level"] == "high") for k, s in sets.items()} for v in ORDER},
               "same_technique": {v: {k: hits(sets[k], v, lambda b: b["match"]) for k in ("held_out", "shown")} for v in ORDER},
               "bench": json.loads((t.OUT / "bench.json").read_text("utf-8"))}
    return data, sets, summary


def report(lang, data, sets, s):
    zh = lang == "zh"
    L = lambda a, b: a if zh else b
    name, n = NAMES[lang], s["tests"]
    av = s["available"]
    lost = {k: sum(d["others_lost"].get(k) != [] for d, _, _ in data.values()) for k in t.OTHERS}
    assert all(d["stats"]["lost"] == 0 for d, _, _ in data.values()), "mini-edr lost events"

    def cell(v, k):
        x = s["medium_or_high"][v][k]
        best = max if not k.startswith("normal") else min
        text = f"{percent(x, n[k])} ({x})"
        return f"**{text}**" if x == best(s["medium_or_high"][w][k] for w in ORDER) else text

    main = table([L("產品", "Product"), L(f"Atomic，未看過（{n['held_out']} 項）", f"Atomic, held out ({n['held_out']})"), L(f"Atomic，開發用（{n['shown']} 項）", f"Atomic, development ({n['shown']})"),
                  L(f"event-generator，開發用（{n['event_generator']} 項）", f"event-generator, development ({n['event_generator']})"), L(f"誤報，未看過（{n['normal_unseen']} 個）", f"False positives, unseen ({n['normal_unseen']})"),
                  L(f"誤報，開發用（{n['normal_seen']} 個）", f"False positives, development ({n['normal_seen']})")],
                 [[name[v], *(cell(v, k) for k in ("held_out", "shown", "event_generator", "normal_unseen", "normal_seen"))] for v in ORDER])

    def spread(tests):
        rows = []
        for v in ORDER:
            c = collections.Counter(r["by"][v]["level"] for r in tests)
            rows.append([name[v], c["high"], c["medium"], c["low"], len(tests) - c["high"] - c["medium"] - c["low"]])
        return table([L("產品", "Product"), L("高", "High"), L("中", "Medium"), L("低", "Low"), L("沒有告警", "No alert")], rows)

    good = [r for r in sets["held_out"] if r["succeeded"]]
    more = table([L("產品", "Product"), L(f"開發用的一半沒有的技術（{n['held_out_new_technique']} 項）", f"Technique not in the development half ({n['held_out_new_technique']})"),
                  L(f"命令成功結束（{len(good)} 項）", f"Command ended with exit code 0 ({len(good)})"), L(f"告警的 ATT&CK 編號與測試相同（{n['held_out']} 項）", f"Alert with the technique ID of the test ({n['held_out']})")],
                 [[name[v], f"{percent(s['medium_or_high'][v]['held_out_new_technique'], n['held_out_new_technique'])} ({s['medium_or_high'][v]['held_out_new_technique']})",
                   f"{percent(hits(good, v), len(good))} ({hits(good, v)})", f"{percent(s['same_technique'][v]['held_out'], n['held_out'])} ({s['same_technique'][v]['held_out']})"] for v in ORDER])
    everything = lambda v: percent(s["medium_or_high_with_all_rules"][v]["held_out"], n["held_out"])

    def excluded():
        rows = []
        for v in ORDER:
            for tool, what in (("falco", "event-generator"), ("atomic", "Atomic Red Team")):
                rows.append(f"- {name[v]}, {what}: " + (", ".join(f"`{r}`" for r in sorted(data[tool][2][v])) or L("無", "none")))
        return "\n".join(rows)

    def details(title, text):
        return f"<details><summary>{title}</summary>\n\n{text}\n\n</details>"

    head = [*(name[v] for v in ORDER)]
    marks = lambda r: [MARK[r["by"][v]["level"]] for v in ORDER]
    generator = table([L("動作", "Action"), *head], [[r["name"], *marks(r)] for r in sorted(sets["event_generator"], key=lambda r: r["name"])])
    atomic = table([L("測試", "Test"), *head], [[f"{r['technique']} {r['name']}".replace("|", "\\|"), *marks(r)] for r in sorted(sets["shown"], key=lambda r: (r["technique"], r["name"]))])
    normal = table([L("程式", "Program"), *head], [[r["name"] + (L("（未看過）", " (unseen)") if k == "normal_unseen" else ""), *marks(r)] for k in ("normal_unseen", "normal_seen") for r in sets[k]])

    text = f"""# {L('攻擊工具實測與產品比較', 'Attack tools and a comparison of products')}

{L('**中文**｜[English](ATTACK-TESTS.en.md)', '[中文](ATTACK-TESTS.md)｜**English**')}

{L(f'以兩套公開的攻擊測試工具執行攻擊動作，由 mini-edr、[Falco](https://github.com/falcosecurity/falco) 與 [Tracee](https://github.com/aquasecurity/tracee) **同時觀察同一批容器**。{s["date"]} 測量，本文由 `test/attack_report.py` 從原始結果產生。',
   f'Two public tools carry out the actions of attackers, while mini-edr, [Falco](https://github.com/falcosecurity/falco) and [Tracee](https://github.com/aquasecurity/tracee) **watch the same containers at the same time**. Measured on {s["date"]}. `test/attack_report.py` writes this page from the raw results.')}

## {L('結果', 'Results')}

{L('數字是出現「中」或「高」級告警的比例，括號內是數量。前三欄越高越好，誤報兩欄越低越好；粗體是該欄最好的結果。依第一欄排序。',
   'Share of tests with an alert of medium or high severity, and their number. Higher is better in the first three columns, lower is better for false positives. The best result of a column is bold. Sorted by the first column.')}

{main}

- {L('**最能代表真實能力的是兩個「未看過」的欄位。** 撰寫規則時沒有看過這些測試與程式的內容。其餘三欄是撰寫規則時的參考，因此對 mini-edr 有利。', '**The held-out and the unseen column say the most.** The content of these tests and programs was not looked at while the rules were written. The other three columns were in view, which favours mini-edr.')}
- {L(f"**只看「高」級時，Falco 全部規則偵測較多**：未看過的攻擊測試為 {percent(s['high'][FALCO_ALL]['held_out'], n['held_out'])}，mini-edr 為 {percent(s['high'][MINI]['held_out'], n['held_out'])}。但它在 {n['normal_unseen']} 個未看過的正常程式中有 {s['high'][FALCO_ALL]['normal_unseen']} 個出現「高」級誤報，mini-edr 為 {s['high'][MINI]['normal_unseen']} 個。",
      f"**At high severity alone, Falco with all rules finds more**: {percent(s['high'][FALCO_ALL]['held_out'], n['held_out'])} of the held-out tests, mini-edr {percent(s['high'][MINI]['held_out'], n['held_out'])}. It also raises high false positives for {s['high'][FALCO_ALL]['normal_unseen']} of the {n['normal_unseen']} unseen programs, mini-edr for {s['high'][MINI]['normal_unseen']}.")}
- {L(f'mini-edr 在 {n["normal_unseen"] + n["normal_seen"]} 個正常程式中沒有出現「高」級誤報。未看過的 {n["normal_unseen"]} 個中，{s["medium_or_high"][MINI]["normal_unseen"]} 個出現「中」級誤報：服務在執行時寫出程式檔（EDR-005），需要設定例外。',
      f'mini-edr raised no false positive of high severity for the {n["normal_unseen"] + n["normal_seen"]} normal programs. {s["medium_or_high"][MINI]["normal_unseen"]} of the {n["normal_unseen"]} unseen ones got one of medium severity, because the service writes program files while it runs (EDR-005). They need an exception.')}
- {L('event-generator 是 Falco 專案為自己的規則製作的測試工具，這一欄對 Falco 有利。', "The event-generator is the Falco project's own test tool, written for Falco's rules, so this column favours Falco as well.")}
- {L('Falco 的預設規則誤報少，偵測到的也少；全部開啟時偵測較多，誤報也多。這是取捨，不是缺陷。', "Falco's default rules raise few false positives and find little. With all rules it finds more and raises more of them. That is a choice, not a defect.")}

### {L('未看過的攻擊測試：其他面向', 'More about the held-out tests')}

{more}

{L('第一欄是開發用的一半完全沒有同一技術（不分子技術）的測試。最後一欄只比對主技術，且只看「中」以上告警；編號相同只表示分類一致，不代表偵測得更好。',
   'The first column has the tests whose technique does not occur in the development half at all, not even with another sub-technique. The last column compares main techniques, for medium and high alerts only. It shows that the classification agrees, not that the detection is better.')}

### {L('告警等級', 'Severity')}

{L(f'未看過的攻擊測試（{n["held_out"]} 項）：', f'Held-out tests ({n["held_out"]}):')}

{spread(sets['held_out'])}

{L(f'正常程式（{n["normal_unseen"] + n["normal_seen"]} 個）：', f'Normal programs ({n["normal_unseen"] + n["normal_seen"]}):')}

{spread(sets['normal_unseen'] + sets['normal_seen'])}

## {L('方法', 'Method')}

| | |
|---|---|
| {L('攻擊工具', 'Attack tools')} | [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) {L('（MIT）的所有 Linux sh／bash 測試，commit `a0e3f9b`；', '(MIT), all tests for Linux with sh or bash, commit `a0e3f9b`; ')}[Falco event-generator](https://github.com/falcosecurity/event-generator) 0.13.0 {L('（Apache-2.0）的所有 syscall 動作', '(Apache-2.0), all syscall actions')} |
| Falco | {L('0.45.2，官方映像檔與文件中的最小權限設定。**預設規則**：映像檔內建的 stable 規則 5.2.0。**全部規則**：另加 incubating 6.0.1 與 sandbox 6.2.0，並開啟其中 14 條預設關閉的規則，設定 `rule_matching=all` 讓每條符合的規則都回報；這不是 Falco 的預設組合，用來呈現它最多能偵測到什麼。兩者在偵測測試中來自同一次執行，預設規則一欄只取 stable 規則的告警；效能測試則分別執行',
                 '0.45.2, the official image with the least privileges from its documentation. **Default rules**: the stable rules 5.2.0 in the image. **All rules**: also incubating 6.0.1 and sandbox 6.2.0, with the 14 rules that are switched off by default, and `rule_matching=all` to report every rule that fits. Falco does not ship like this; it shows the most that Falco can find. In the detection tests both come from the same run, and the default column has the alerts of stable rules only. The performance test ran them separately')} |
| Tracee | {L('0.24.1，官方映像檔，全部內建特徵', '0.24.1, the official image with all its signatures')} |
| mini-edr | {L('預設設定，沒有例外，沒有 IP 情資', 'default settings, no exceptions, no IP lists')} |
| {L('執行方式', 'How tests run')} | {L('每項測試在新的容器中執行，沒有網路，也沒有額外權限。由名為 `apache2` 的程序啟動，代表被入侵的網站服務；三個產品的規則都認得這個名稱', 'Each test runs in a new container without network and without additional rights. A process called `apache2` starts it and stands in for a compromised web service. The rules of all three products know this name')} |
| {L('計分', 'What counts')} | {L('該容器出現「中」以上告警。Falco 的 Notice 視為中，Warning 以上視為高；Tracee 的嚴重度 2 視為中，3 視為高', 'An alert of medium or high severity for that container. For Falco, Notice is medium, and Warning and above are high. For Tracee, severity 2 is medium and 3 is high')} |
| {L('對照', 'Control')} | {L('以同樣的方式執行無害命令：Atomic 的對照是建立暫存檔、`$(date)` 與執行腳本，event-generator 的對照是執行複製的程式。**被觸發的規則在該欄不算偵測，三個產品都一樣**，清單見下；在正常程式中仍算誤報', 'Harmless commands run the same way: a temporary file, `$(date)` and a script for Atomic, a copied program for the event-generator. **Rules that they trigger do not count as a detection in that column, for any product.** See the list below. For normal programs they still count as false positives')} |
| {L('未看過的一半', 'Held out')} | {L('依測試編號的 SHA-256 分成兩半，其中一半只看數量，不看內容', 'The SHA-256 of the test ID divides the tests into two halves. For one of them only the numbers are looked at')} |
| {L('環境', 'Computer')} | Docker Desktop, WSL2, Linux 6.18, 16 CPU |
| {L('偵測測試中遺失的事件', 'Events lost in the detection tests')} | mini-edr 0{L('；Falco 與 Tracee 沒有回報遺失', '; Falco and Tracee reported none')} |

## {L('解讀時要知道的事', 'What to know when reading the numbers')}

{L(f'''1. **由作者自己測量**，每項測試一次，在一台電腦上。歡迎用下方指令重現。
2. 規則是在看著 event-generator、Atomic Red Team 的開發用一半，以及 {n["normal_seen"]} 個正常程式的情況下寫成的。Falco 與 Tracee 沒有針對它們調校，所以這三欄對 mini-edr 有利。
3. 兩半依「測試」而非「技術」區分，許多未看過的測試與開發用測試只有細節不同；完全沒看過的技術另外列在「其他面向」。調校期間看過幾次這一半的總數，沒有看過內容；未看過的正常程式只在規則定版後測量一次。
4. **mini-edr 只判斷服務啟動的程式。** 直接以 `docker exec`、ssh 或排程執行同樣的命令，或由它不認識的程式啟動時，告警會少很多；Falco 與 Tracee 監看所有程式。這是 mini-edr 誤報少的主要原因，也是它的限制。例如未看過的 {n["normal_unseen"]} 個正常程式中，有 {len(OTHER)} 個（{"、".join(OTHER)}）不是它認得的服務，行為規則不會檢查；其餘 {n["normal_unseen"] - len(OTHER)} 個中有 {s["medium_or_high"][MINI]["normal_unseen"]} 個出現誤報。
5. Atomic 的 {av["held_out"] + av["shown"]} 項中有 {n["held_out"] + n["shown"]} 項能執行，event-generator 的 {av["event_generator"]} 項中有 {n["event_generator"]} 項。未計入的是缺少必要條件、以結束代碼 2、126 或 127（用法錯誤或找不到程式）結束，以及 event-generator 在容器中自行略過的動作。容器拒絕該動作或因為沒有網路而失敗，仍算執行。mini-edr 主要看命令，所以也會回報被拒絕的動作；有些 Falco 規則要等系統呼叫成功。只計結束代碼為 0 的命令時，結果見「其他面向」。
6. 誤報只看每個程式第一次啟動後約 40 秒，沒有實際負載，不是正式環境的誤報率。
7. **沒有測量商業 EDR**，也不宣稱與它們的比較結果。它們通常還有自動回應、集中管理與雲端分析，不在這項測試的範圍。''',
   f'''1. **Measured by the author**, once for each test, on one computer. You are welcome to repeat it with the commands below.
2. The rules were written with the event-generator, the development half of Atomic Red Team and {n["normal_seen"]} normal programs in view. Falco and Tracee were not tuned on them, so these three columns favour mini-edr.
3. The halves are divided by test, not by technique. Many held-out tests differ from a development test only in details. Techniques that were never seen are listed under "More about the held-out tests". The totals of this half were looked at a few times during tuning, but never its content. The unseen normal programs were measured once, after the rules were finished.
4. **mini-edr only judges programs that services start.** If the same commands are run with `docker exec`, ssh or a scheduled job, or by a program it does not know, there are far fewer alerts. Falco and Tracee watch every program. This is the main reason why mini-edr raises few false positives, and also its limit. {len(OTHER)} of the {n["normal_unseen"]} unseen normal programs ({", ".join(OTHER)}), for example, are no services that it knows, so its behaviour rules do not look at them. {s["medium_or_high"][MINI]["normal_unseen"]} of the other {n["normal_unseen"] - len(OTHER)} got a false positive.
5. {n["held_out"] + n["shown"]} of {av["held_out"] + av["shown"]} Atomic tests and {n["event_generator"]} of {av["event_generator"]} actions of the event-generator could run. Left out are tests with a missing requirement, those that ended with exit code 2, 126 or 127 (wrong usage or program not found), and actions that the event-generator skips in a container. A test that the container refused, or that failed without network, still counts as run. mini-edr mostly looks at commands and so also reports refused actions. Some rules of Falco need a system call that succeeds. The table further up shows the results for commands with exit code 0.
6. False positives are those within about 40 seconds after the first start of each program, without load. This is not a false positive rate for production.
7. **No commercial EDR was measured**, and nothing is claimed about them. They usually have automatic response, central management and analysis in the cloud, which are outside this test.''')}

## {L('不計分的規則', 'Rules that do not count')}

{L(f"每項 Atomic 測試都由網站服務啟動 shell 開始。Falco 的預設規則 `Run shell untrusted`、Tracee 的 `Web server spawned a shell` 與 mini-edr 的 EDR-001、EDR-002 會回報這個動作，但無害命令同樣會觸發，因此不計。表中的數字是各產品在這個 shell 之外還回報了什麼。如果全部計入，未看過的攻擊測試為：" + "；".join(f"{name[v]} {everything(v)}" for v in ORDER) + "。",
   f"Every Atomic test begins with a web server that starts a shell. Falco's default rule `Run shell untrusted`, Tracee's `Web server spawned a shell` and EDR-001 and EDR-002 of mini-edr report that, but a harmless command triggers them too, so they do not count. The numbers show what each product reports beyond that shell. With all rules counted, the held-out tests would give: " + ", ".join(f"{name[v]} {everything(v)}" for v in ORDER) + ".")}

{excluded()}

{L('例外：event-generator 有三個動作本身就是「放入並執行程式」，對它們而言，複製程式所觸發的規則仍然計分。', 'One exception: three actions of the event-generator are about dropping a program. For them the rules triggered by a copied program do count.')}

## {L('逐項結果', 'Results in detail')}

{L('● 高　◐ 中　○ 低　· 沒有告警，但 mini-edr 的輸出有相關事件　空白：沒有', '● high   ◐ medium   ○ low   · no alert, but the output of mini-edr has events   empty: nothing')}

{details(L(f'正常程式（{n["normal_unseen"] + n["normal_seen"]} 個）', f'Normal programs ({n["normal_unseen"] + n["normal_seen"]})'), normal)}

{details(f'Falco event-generator ({n["event_generator"]})', generator)}

{details(L(f'Atomic Red Team，開發用的一半（{n["shown"]} 項）', f'Atomic Red Team, development half ({n["shown"]})'), atomic)}

{L('未看過的一半只公布數量，之後的版本才能繼續用它驗收。', 'Only the numbers of the held-out half are published, so that it can judge later versions too.')}

## {L('重現', 'Repeat it')}

```sh
docker compose build
python3 test/attack_tools.py run --compare   # {L('約 10 分鐘，會下載測試用的映像檔', 'about 10 minutes; downloads the images for the tests')}
python3 test/bench.py 7 --compare            # {L('約 10 分鐘', 'about 10 minutes')}
python3 test/attack_report.py
```
"""
    assert set(lost.values()) == {0}, lost
    return text


if __name__ == "__main__":
    data, sets, summary = collect()
    for lang, f in (("zh", "ATTACK-TESTS.md"), ("en", "ATTACK-TESTS.en.md")):
        (t.ROOT / f).write_text(report(lang, data, sets, summary), "utf-8", newline="\n")
    (t.ROOT / "docs" / "attack-tests.json").write_text(json.dumps(summary, indent=1) + "\n", "utf-8", newline="\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "bench"}, indent=1))

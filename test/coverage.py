#!/usr/bin/env python3
"""Measure what mini-edr sees of each CVE lab.

Usage: python3 test/coverage.py run [--labs path] [name ...]    (all labs that have no result yet)
       python3 test/coverage.py show [name ...]                  (the differences, without the held-out labs)
       python3 test/coverage.py report                          (writes COVERAGE.md and COVERAGE.en.md)

The labs are not changed. Every PoC tests a vulnerable and a patched version with the
same input, so what appears only with the vulnerable one is caused by the vulnerability:

  one container    the PoC runs with the vulnerable version in both places, then with the
                   patched version in both places (a read-only mount over the other folder)
  two containers   the lab's own run.sh; the two containers are compared

Each is done twice. Only what both vulnerable runs show and no patched run shows counts.
"""
import argparse, collections, hashlib, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "test" / "coverage"  # raw results, not for the repository
CONFIG = json.loads((ROOT / "test" / "coverage.json").read_text("utf-8"))
MIN_FREE_GB = 14
RUN = f"edr-cov-{int(time.time())}"
say_lock = threading.Lock()


def say(*a):
    with say_lock:
        print(time.strftime("%H:%M:%S"), *a, flush=True)


def sh(args, timeout=900, check=True, **kw):
    r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))[:300]}\n{r.stdout[-3000:]}")
    return r.stdout


def docker(*args, **kw):
    return sh(["docker", *args], **kw)


def git_bash():
    """Git's bash: on Windows a plain "bash" may be the one of WSL."""
    if os.name != "nt":
        return "bash"
    return next(str(p / "bin" / "bash.exe") for p in Path(shutil.which("git")).resolve().parents if (p / "git-bash.exe").exists())


# --- labs -------------------------------------------------------------------------------

def load_labs(base):
    """Name, category and CWE come from the tables in the README of the lab repository."""
    labs, category = {}, 0
    for line in (base / "README.md").read_text("utf-8").splitlines():
        if m := re.match(r"### (\d)\. ", line):
            category = int(m[1])
        m = re.match(r"\| \*\*\[([^]]+)\]\(([^)]+)/README\.md\)\*\*<br>\[(CVE-[\d-]+)\]", line)
        if m:
            cells = line.split("|")
            folder = m[2].split("/")[-1]
            labs[folder] = {"id": folder, "name": m[1], "cve": m[3], "category": category,
                            "cwe": re.search(r"CWE-\d+", cells[4])[0], "dir": str(base / m[2]), "held_out": False}
    # About a fifth of each category is held out: measured, but not looked at while rules are written.
    for c in range(1, 7):
        mine = sorted((l for l in labs.values() if l["category"] == c and l["id"] not in CONFIG["used_for_rules"]),
                      key=lambda l: hashlib.sha256(l["cve"].encode()).hexdigest())
        total = sum(l["category"] == c for l in labs.values())
        for i, l in enumerate(mine):
            l["held_out"] = i < max(1, round(total / 5))
    for name, extra in CONFIG["labs"].items():
        labs[name].update(extra)
    return labs


# --- running ----------------------------------------------------------------------------

def compose_file(lab):
    # Not checked with exists(): the path may be longer than Python can open on Windows.
    return Path(lab["dir"]) / lab.get("folder", "lab") / "compose.yaml"


def run_swapped(lab, tmp):
    """One container with both versions. Returns outputs and container ids of each run."""
    f = compose_file(lab)
    base = ["compose", "-f", str(f)]
    cfg = json.loads(docker(*base, "config", "--format", "json"))
    lab["images"] = [v["image"] for v in cfg["services"].values() if "image" in v]
    service = lab.get("service") or ("lab" if "lab" in cfg["services"] else next(s for s in cfg["services"] if "build" in cfg["services"][s]))
    docker(*base, "build", service, timeout=1800)
    image = cfg["services"][service]["image"]
    vuln, patched = lab.get("paths", ["/opt/vuln", "/opt/patched"])

    def one(kind):
        """kind: O = unchanged, V = vulnerable twice, P = patched twice"""
        project = f"{RUN}-{lab['id']}-{kind}".lower()
        over = {"services": {s: {"container_name": None} for s in cfg["services"] if "container_name" in cfg["services"][s]}}
        svc = over["services"].setdefault(service, {})
        if kind[0] != "O":
            src, dst = (vuln, patched) if kind[0] == "V" else (patched, vuln)
            if lab.get("files"):
                svc["image"] = f"{RUN}-{lab['id']}:{kind[0]}".lower()
            else:
                svc["volumes"] = [{"type": "image", "source": image, "target": dst, "image": {"subpath": src.strip("/")}}]
        text = json.dumps(over).replace('"container_name": null', '"container_name": !reset null')
        o = tmp / f"{lab['id']}-{kind}.yaml"
        o.write_text(text, "utf-8")
        cmd = ["compose", "-p", project, "-f", str(f), "-f", str(o)]
        name = f"{project}-main"
        try:
            out = docker(*cmd, "run", "--name", name, "-T", service, check=False, timeout=900)
            ids = {"main": docker("inspect", "-f", "{{.Id}}", name).strip()[:12]}
            for c in docker(*cmd, "ps", "-a", "-q").split():
                ids.setdefault(c[:12], c[:12])
            return out, ids["main"]
        finally:
            docker(*cmd, "down", "-v", "--remove-orphans", check=False)

    made = []
    if lab.get("files"):
        for k, (src, dst) in {"v": (vuln, patched), "p": (patched, vuln)}.items():
            tag = f"{RUN}-{lab['id']}:{k}".lower()
            sh(["docker", "build", "-q", "-t", tag, "-"], input=f"FROM {image}\nCOPY --from={image} {src} {dst}\n")
            made.append(tag)
    try:
        runs = {"O": one("O")}
        for pair in (("O1", "O2"),) if lab.get("split") else (("V1", "P1"), ("V2", "P2")):
            with ThreadPoolExecutor(1 if lab.get("alone") else 2) as ex:
                runs.update(zip(pair, ex.map(one, pair)))
    finally:
        for tag in made:
            docker("image", "rm", tag, check=False)
    return {k: v[0] for k, v in runs.items()}, {k: [v[1]] for k, v in runs.items() if k != "O"}


def run_containers(lab, created):
    """One container per version: the lab's own script, twice."""
    f = compose_file(lab)
    # On Windows "python3" can be a stub that only opens the store, so the scripts get this Python under that name.
    OUT.mkdir(exist_ok=True)
    (OUT / "bin").mkdir(exist_ok=True)
    (OUT / "bin" / "python3").write_text(f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n', "utf-8", newline="\n")
    env = {**os.environ, "PYTHONUTF8": "1", "PATH": f"{OUT / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    if not lab.get("keep_project"):
        env["COMPOSE_PROJECT_NAME"] = f"{RUN}-{lab['id']}".lower()
    cfg = json.loads(docker("compose", "-f", str(f), "config", "--format", "json"))
    lab["images"] = [v["image"] for v in cfg["services"].values() if "image" in v]
    outs, ids = {}, {}
    if lab.get("short_path"):  # curl on Windows cannot open files with a path over 260 characters
        f = Path(shutil.copytree(("\\\\?\\" if os.name == "nt" else "") + str(f.parent), Path(tempfile.gettempdir()) / f"{RUN}-lab", ignore=shutil.ignore_patterns("_*"))) / f.name
    for n in "12":
        start = len(created)
        try:
            outs["R" + n] = sh([git_bash(), "-c", lab.get("run", "bash run.sh")], cwd=f.parent, env=env, check=False, timeout=3000)
        finally:
            docker("compose", "-f", str(f), *sum((["--profile", p] for p in lab.get("profiles", [])), []),
                   "down", "-v", "--remove-orphans", check=False, env=env)
        time.sleep(1)
        for side in ("vuln", "patched"):
            ids[side[0].upper() + n] = [c["id"] for c in created[start:] if re.search(lab[side], c["name"] + " " + c["image"])]
    if lab.get("short_path"):
        shutil.rmtree(f.parent, ignore_errors=True)
    return outs, ids


def watch_created(created, stop):
    p = subprocess.Popen(["docker", "events", "--filter", "type=container", "--filter", "event=create", "--format", "{{json .}}"],
                         stdout=subprocess.PIPE, text=True, encoding="utf-8")
    def loop():
        for line in p.stdout:
            e = json.loads(line)["Actor"]
            created.append({"id": e["ID"][:12], "name": e["Attributes"].get("name", ""), "image": e["Attributes"].get("image", "")})
    threading.Thread(target=loop, daemon=True).start()
    stop.append(p.terminate)


def images():
    return set(docker("images", "--format", "{{.Repository}}:{{.Tag}}").split())


def cmd_run(a, labs):
    todo = [l for l in labs.values() if (l["id"].split("-CVE")[0] in a.names or l["id"] in a.names) or
            (not a.names and not (OUT / f"{l['id']}.json").exists())]
    if a.names and len(todo) < len(a.names):
        sys.exit("unknown lab name")
    OUT.mkdir(exist_ok=True)
    docker("compose", "-f", str(ROOT / "compose.yaml"), "build", timeout=900)
    image = json.loads(docker("compose", "-f", str(ROOT / "compose.yaml"), "config", "--format", "json"))["services"]["mini-edr"]["image"]
    build = docker("inspect", "-f", "{{.Id}}", image).strip()[7:19]
    old = [f.stem for f in OUT.glob("*.json") if json.loads(f.read_text("utf-8")).get("build") != build]
    if old and not a.names:
        sys.exit(f"{len(old)} results in {OUT} are from another build of mini-edr; move them away first")
    before, stop, created = images(), [], []
    sensor, log_path = f"{RUN}-sensor", OUT / f"{RUN}.log"
    docker("compose", "-f", str(ROOT / "compose.yaml"), "-f", str(ROOT / "test" / "compose.yaml"), "run", "-d", "--name", sensor, "mini-edr", "-alerts-only=false")
    log_file = open(log_path, "wb")
    tail = subprocess.Popen(["docker", "logs", "-f", sensor], stdout=log_file, stderr=subprocess.STDOUT)
    failures = []
    results = {}

    def work(lab):
        if shutil.disk_usage(ROOT).free < MIN_FREE_GB << 30:
            failures.append((lab["id"], "skipped: little disk space left"))
            return
        t = time.time()
        try:
            if "vuln" in lab:
                outs, ids = run_containers(lab, created)
            else:
                with tempfile.TemporaryDirectory() as tmp:
                    outs, ids = run_swapped(lab, Path(tmp))
            passed = all(re.search(lab.get("expect", r"\[PASS\]"), o, re.M) for k, o in outs.items() if k[0] in "OR")
            results[lab["id"]] = {"lab": lab["id"], "passed": passed, "ids": ids, "outputs": outs, "seconds": round(time.time() - t), "from": t, "to": time.time()}
            o = [plain(outs[k]) for k in ("V1", "P1") if k in outs]
            if len(o) == 2 and o[0] == o[1]:
                say(f"{lab['id']:45} WARNING: the same output with both versions")
            say(f"{lab['id']:45} {'PoC ok' if passed else 'PoC NOT as expected'} {round(time.time() - t)} s")
        except Exception as e:
            failures.append((lab["id"], str(e)))
            say(f"{lab['id']:45} ERROR {str(e)[-300:]}")
        finally:
            for i in lab.get("images", []):  # only those that this run built or pulled
                if "@" not in i and (i if ":" in i.split("/")[-1] else i + ":latest") not in before:
                    docker("image", "rm", i, check=False)

    try:
        for _ in range(50):
            if '"ready"' in log_path.read_text("utf-8", "replace"):
                break
            time.sleep(0.2)
        else:
            sys.exit("sensor did not start")
        watch_created(created, stop)
        # Labs with published ports or little room for others run one after another.
        single = [l for l in todo if "vuln" in l or l.get("alone")]
        shared = [l for l in todo if l not in single]
        with ThreadPoolExecutor(a.jobs) as ex:
            list(ex.map(work, shared))
        for l in single:
            work(l)
        time.sleep(1)
    finally:
        docker("stop", sensor, check=False)
        tail.wait(30)
        log_file.close()
        docker("rm", "-f", "-v", sensor, check=False)
        for s in stop:
            s()

    # Keep only the containers of the labs; the log may name others on this computer.
    owner = {i: (r, k) for r in results.values() for k, v in r["ids"].items() for i in v}
    for r in results.values():
        r["events"] = {k: [] for k in r["ids"]}
    stats, version, lost = None, None, []
    with open(log_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e["type"] == "stats":
                if e["lost"] > (stats["lost"] if stats else 0):
                    lost.append((datetime.fromisoformat(e["time"]).timestamp(), e["lost"] - (stats["lost"] if stats else 0), e.get("lost_by_kind")))
                stats = e
            elif e["type"] == "ready":
                version = e["version"]
            elif e.get("container") in owner:
                r, k = owner[e["container"]]
                r["events"][k].append(e)
    os.remove(log_path)
    for at, n, kinds in lost:
        during = [r["lab"] for r in results.values() if r["from"] <= at <= r["to"] + 61]
        say(f"{n} events lost until {time.strftime('%H:%M:%S', time.localtime(at))}, by kind so far {kinds}, during:", *during)
    for r in results.values():
        r["lost"] = sum(n for at, n, _ in lost if r["from"] <= at <= r["to"] + 61)  # the sensor writes the number every minute
        r |= {"version": version, "build": build, "date": time.strftime("%Y-%m-%d")}
        (OUT / f"{r['lab']}.json").write_text(json.dumps(r, ensure_ascii=False), "utf-8")
    say(f"{len(results)} measured, {len(failures)} failed; {stats and stats['events']} events, {stats and stats['lost']} lost")
    new = sorted(images() - before)
    say("new images:", *new or ["none"])
    for name, why in failures:
        print("FAILED", name, why[-1500:])
    return 1 if failures or not stats or stats["lost"] else 0


# --- comparing --------------------------------------------------------------------------

def plain(s):
    """Text without the parts that differ in every run."""
    s = re.sub(r"\b(patched|fixed)\b|(?<=_)fixed\b", "vuln", s)
    s = re.sub(r"\b[0-9a-f]{8,}\b", "#", s)
    s = re.sub(r"(/tmp/[A-Za-z.-]*?)[A-Za-z0-9_]{6,}", r"\1#", s)
    return re.sub(r"\d+", "#", s)


def address(dest):
    host, _, port = dest.rpartition(":")
    host = re.sub(r"^(172\.(1[6-9]|2\d|3[01])|192\.168)\..*", "container network", host)  # changes with every run
    return host if int(port) >= 32768 else f"{host}:{port}"


def key(e):
    file = plain(e.get("path") or "(too long)")
    if e["type"] == "file":
        return "file", "write", file
    if e["type"] in ("rename", "read", "delete", "chmod", "symlink"):
        return "file", e["type"], file
    if e["type"] in ("trace", "socket"):
        return e["type"], str(e.get("proto", "")), e.get("chain", "").split(" > ")[-1]
    if e["type"] == "crash":
        return "crash", e["signal"], e.get("chain", "").split(" > ")[-1]
    if e["type"] == "connect":
        return "connect", e["proto"], address(e["dest"])
    subject = plain(e.get("path") or (address(e["dest"]) if e.get("dest") else " ".join(e.get("args") or [])))[:300]
    if e["type"] == "exec":
        return "exec", plain(e.get("script") or e["exe"]), subject
    return "alert", f"{e['severity']} {e['rule']} {e['reason'] if e['rule'].startswith('sigma:') else ''}".strip(), subject


def compare(r, lab):
    runs = r["events"]
    if lab.get("split"):  # both versions in one container: told apart by the program's path
        def part(k, version):
            return [e for e in runs[k] if f"/opt/{version}" in " ".join([e["chain"], *(e.get("args") or [])])]
        runs = {"V1": part("O1", "vuln"), "V2": part("O2", "vuln"), "P1": part("O1", "patched"), "P2": part("O2", "patched")}
    ignore = lab.get("ignore")
    n = {k: collections.Counter(x for x in map(key, v) if not (ignore and re.search(ignore, " ".join(x)))) for k, v in runs.items()}
    # An alert counts if no patched run raised it. An event also counts if it is more frequent in each vulnerable run.
    more = {x for x in n["V1"] if min(n["V1"][x], n["V2"][x]) > max(n["P1"][x], n["P2"][x])}
    alerts = sorted(x for x in more if x[0] == "alert" and not n["P1"][x] + n["P2"][x])
    events = sorted(x for x in more if x[0] != "alert")
    both = sorted(x for x in n["P1"] | n["P2"] if x[0] == "alert")
    severities = {a[1].split()[0] for a in alerts}
    level = "high" if severities & {"high", "critical"} else "clue" if alerts else "event" if events else "none"
    return {"level": level, "alerts": alerts, "events": events, "both": both, "seen": all(n.values())}


GAPS = {  # what mini-edr would need, for the labs without an alert
    "rule": (("需要基準", "服務覆寫自己的設定檔；要先知道哪些寫入屬於正常，才能判斷"),
             ("A baseline", "The service overwrites its own settings. To judge this, one has to know which writes are normal")),
    "internal": (("需要基準", "服務連到本機的其他服務；要先知道哪些連線屬於正常，才能判斷"),
                 ("A baseline", "The service connects to other services of the machine. To judge this, one has to know which connections are normal")),
    "read": (("讀取檔案", "PoC 讀取 lab 自備的假機密檔；EDR-012 只認得真實的憑證檔名"),
             ("Reads of files", "The PoC reads a made-up secret of the lab. EDR-012 knows the names of real credential files only")),
    "rename": (("檔案改名", "上傳的檔案先寫成暫存檔再改名"), ("Renamed files", "The upload is written to a temporary file, then renamed")),
    "crash": (("程式崩潰", "程式沒有因訊號結束，EDR-011 看不到"), ("Crashes", "No signal ends the program, so EDR-011 sees nothing")),
    "resource": (("資源用量", "CPU 或記憶體用量異常，目前不收"), ("Use of resources", "Too much CPU time or memory, which is not recorded")),
    "memory": (("看不到", "記憶體內容或計算結果錯誤，程式照常執行"), ("Not visible", "Wrong memory content or results, while the program runs on")),
    "app": (("應用程式日誌", "攻擊與正常請求在作業系統層沒有差別，要靠應用程式或資料庫的日誌"),
            ("Application logs", "For the operating system the attack looks like a normal request. Only the log of the application or database shows it")),
}
LEVELS = {"high": ("高度告警", "High alert"), "clue": ("只有線索", "Clue only"), "event": ("有事件、沒告警", "Events, no alert"), "none": ("看不到", "Nothing")}
CATEGORIES = [("注入與程式碼執行", "Injection and code execution"), ("記憶體安全", "Memory safety"), ("存取控制與授權", "Access control and authorisation"),
              ("SSRF 與輸入導向", "SSRF and steered input"), ("資源耗盡", "Exhausted resources"), ("加密與憑證驗證", "Cryptography and verification")]


def cmd_report(labs):
    rows, held, false_alarms, bad = [], collections.Counter(), {}, []
    for l in labs.values():
        f = OUT / f"{l['id']}.json"
        r = json.loads(f.read_text("utf-8")) if f.exists() else None
        c = compare(r, l) if r else None
        if not r or not r["passed"] or not c["seen"]:
            bad.append(l["id"])
            continue
        if l["held_out"]:  # only the number of alerts, so that no rule can be fitted to a lab
            held[l["category"], c["level"] if c["alerts"] else "no alert"] += 1
            continue
        review = CONFIG["review"].get(l["id"].split("-CVE")[0], {})
        if c["level"] == "event" and review.get("incidental"):
            c["level"] = "none"
        if not c["alerts"] and not review:
            bad.append(l["id"] + " (not reviewed)")
        high = sorted({a[1].split(" ", 1)[1] for a in c["alerts"] if a[1].split()[0] in ("high", "critical")})
        for a in c["both"]:
            if a[1].split()[0] in ("high", "critical"):
                false_alarms.setdefault((l["name"], a[1].split(" ", 1)[1]), []).append(a[2])
        rows.append({**l, **c, "lost": r["lost"], "high": high, "review": review, "payload_only": high == ["EDR-003"]})
    total = collections.Counter(x["level"] for x in rows)
    h = {k: sum(v for (_, a), v in held.items() if a == k) for k in ("high", "clue", "no alert")}
    date = max(json.loads((OUT / f"{x['id']}.json").read_text("utf-8"))["date"] for x in rows)
    for n, f in enumerate(("COVERAGE.md", "COVERAGE.en.md")):
        text = coverage_page(n, rows, h, total, false_alarms, len(labs), date)
        (ROOT / f).write_text(text + "\n", "utf-8", newline="\n")
    if bad:
        print("not usable:", *bad)
    (ROOT / "test" / "coverage-result.json").write_text(json.dumps({"held_out": h, "labs": {x["id"]: {
        "level": x["level"], "alerts": sorted({a[1] for a in x["alerts"]})} for x in rows}}, ensure_ascii=False, indent=1) + "\n", "utf-8", newline="\n")
    print(len(rows), "labs,", dict(total), "held out:", h)
    return 1 if bad else 0


def coverage_page(n, rows, h, total, false_alarms, labs, date):
    """n is 0 for Chinese, 1 for English."""
    L = lambda *texts: texts[n]
    comma = L("、", ", ")
    short = lambda rule: re.sub(r"^sigma:\S+ (.*)", L(r"Sigma：\1", r"Sigma: \1"), rule)
    count = lambda level, category=None: sum(x["level"] == level and category in (None, x["category"]) for x in rows)
    held = sum(h.values())
    weak = [x["name"] for x in rows if x["payload_only"]]
    silent = total["event"] + total["none"]
    line = lambda *cells: "| " + " | ".join(map(str, cells)) + " |"
    repo = "[cve-repro-2026](https://github.com/and910805/cve-repro-2026)"
    out = [L("# 偵測涵蓋率", "# Detection coverage"), "", L("**中文**｜[English](COVERAGE.en.md)｜[回 README](README.md)", "[中文](COVERAGE.md)｜**English**｜[Back to the README](README.en.md)"), "",
           L(f"以 {repo} 的 {labs} 個 CVE lab 測量 mini-edr 看得到什麼。{date} 測量，由 `test/coverage.py` 產生。",
             f"What mini-edr sees of the {labs} CVE labs in {repo}. Measured on {date}; `test/coverage.py` writes this page."), "",
           L(f"""## 方法

每支 PoC 對漏洞版與修補版送出相同的輸入。**只在漏洞版出現的告警與事件，才算是漏洞造成的。** 每組跑兩次，兩次都出現才列入。lab 的程式沒有修改。

- 兩版在同一個容器的 lab：同一支 PoC 跑兩種組合，一種兩邊都是漏洞版，一種兩邊都是修補版，再比較兩者。
- 兩版各有容器的 lab：執行 lab 原本的腳本，比較兩個容器。
- PyJWT 例外：產生測試 token 需要漏洞版，因此在同一個容器內依程式路徑區分兩版。
- Gitea 的官方修補擋不住攻擊，對照組是關閉該功能的設定。

{labs} 個 lab 中有 {held} 個留作驗收：依 CVE 編號的雜湊值從每個類別抽約五分之一，只公布告警數量，寫規則時不看內容。以下表格只列其餘 {len(rows)} 個。

## 結果
""", f"""## Method

Each PoC sends the same input to the vulnerable and to the patched version. **Only alerts and events that appear with the vulnerable version alone count as caused by the vulnerability.** Everything runs twice, and only what appears both times is listed. The labs were not changed.

- Labs with both versions in one container: the PoC runs once with the vulnerable version in both places and once with the patched version in both, and the two runs are compared.
- Labs with one container per version: the script of the lab runs as it is, and the two containers are compared.
- PyJWT is an exception. The vulnerable version is needed to make the test token, so the two versions are told apart by their path inside one container.
- The official patch of Gitea does not stop the attack. It is compared with a setting that switches the feature off.

{held} of the {labs} labs are held out: about a fifth of each category, chosen by the hash of the CVE number. Only the number of their alerts is published, and nobody looks at the content while writing rules. The tables below list the other {len(rows)}.

## Results
"""), line(L("類別", "Category"), *(v[n] for v in LEVELS.values()), L("合計", "Total")), "|---|" + "---:|" * (len(LEVELS) + 1)]
    for i, name in enumerate(CATEGORIES, 1):
        out.append(line(name[n], *(count(k, i) for k in LEVELS), sum(x["category"] == i for x in rows)))
    out += [line(L("**合計**", "**Total**"), *(f"**{total[k]}**" for k in LEVELS), f"**{len(rows)}**"), "",
            L(f"留作驗收、未看過內容的 {held} 個：高度告警 {h['high']}，只有線索 {h['clue']}，沒有告警 {h['no alert']}。",
              f"The {held} held-out labs: high alert {h['high']}, clue only {h['clue']}, no alert {h['no alert']}."), "",
            L("「線索」是中、低等級的告警。", "A clue is an alert of medium or low severity."), ""]
    lost = {x["name"]: x["lost"] for x in rows if x["lost"]}
    names = comma.join(f"{k}（{v:,}）" if n == 0 else f"{k} ({v:,})" for k, v in lost.items())
    out += [L(f"遺失事件的 lab：{names}。只有檔案事件，發生在服務第一次啟動、大量寫入檔案時；其他 lab 沒有遺失。", f"Labs with lost events: {names}. Only file events, while the service started for the first time and wrote many files. The other labs lost none.")
            if lost else L("沒有遺失事件。", "No events were lost."), ""]
    if weak:
        out += [L(f"**高度告警有一部分取決於 PoC 執行的指令。** {total['high']} 個高度告警中，{len(weak)} 個（{comma.join(weak)}）只觸發 EDR-003，也就是因為 PoC 執行了 `id` 之類的查詢指令。攻擊者改用其他指令時，可能只剩線索。",
                  f"**Some high alerts depend on the command in the PoC.** {len(weak)} of the {total['high']} ({comma.join(weak)}) only trigger EDR-003, because the PoC runs `id` or a similar command. With another command there may be no more than a clue."), ""]
    out += [L(f"## 缺口\n\n沒有告警的 {silent} 個 lab，需要什麼才看得到：\n", f"## Gaps\n\nWhat it would take to see the {silent} labs without an alert:\n"),
            line(L("需要", "Needed"), L("lab 數", "Labs"), L("原因", "Why"), "Lab"), "|---|---:|---|---|"]
    gaps = collections.defaultdict(list)
    for x in rows:
        if x["level"] in ("event", "none"):
            gaps[x["review"]["gap"]].append(x["name"])
    for g, names in sorted(gaps.items(), key=lambda t: (t[0] == "app", t[0] == "memory", -len(t[1]))):
        out.append(line(GAPS[g][n][0], len(names), GAPS[g][n][1], comma.join(names)))
    out += ["", L("## 誤報\n\n修補版也出現的高度告警，與漏洞無關：\n", "## False positives\n\nHigh alerts that the patched version raises too, so they are not about the vulnerability:\n")]
    if false_alarms:
        out += [line("Lab", L("規則", "Rule"), L("種類數", "Kinds"), L("例子", "Example")), "|---|---|---:|---|"]
        for (name, rule), what in sorted(false_alarms.items()):
            out.append(line(name, short(rule), len(what), "`" + min(what, key=len)[:80].replace("|", "\\|") + "`"))
    else:
        out.append(L("沒有。", "None."))
    out += ["", L("## 各 lab\n", "## Lab by lab\n"), line("CWE", "Lab", L("結果", "Result"), L("告警規則或缺口", "Rule or gap")), "|---|---|---|---|"]
    for x in sorted(rows, key=lambda x: (x["category"], int(x["cwe"][4:]), x["name"])):
        rules = x["high"] or sorted({a[1].split(" ", 1)[1] for a in x["alerts"]})
        why = comma.join(map(short, rules)) if x["alerts"] else GAPS[x["review"]["gap"]][n][0]
        out.append(line(x["cwe"], x["name"] + L(f"（{x['cve']}）", f" ({x['cve']})"), LEVELS[x["level"]][n], why))
    out.append(L("""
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

需要先取得 cve-repro-2026，並放在本資料夾旁邊，或以 `--labs` 指定位置。React2Shell 與 PHP2Shell 要先執行各自的 `fetch.sh`。""", """
## Limits

- All PoCs are harmless. Most run `id` or write a marker file. Real attacks go on and leave more traces, and the same vulnerability used in another way can give another result.
- The gaps were judged by hand from what the PoC does. They are not measured.
- Most labs are minimal test programs, not whole products, so the number of false positives says little about production.
- Measured on Docker Desktop (WSL2) only.

## Measure again

```sh
python3 test/coverage.py run            # labs without a result; give names to repeat some
python3 test/coverage.py report         # updates this page
```

This needs cve-repro-2026 beside this folder, or `--labs` with its place. Run the `fetch.sh` of React2Shell and PHP2Shell first."""))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["run", "report", "list", "show"])
    ap.add_argument("names", nargs="*")
    ap.add_argument("--labs", default=str(ROOT.parent / "cve-repro-2026"))
    ap.add_argument("--jobs", type=int, default=3)
    a = ap.parse_args()
    labs = load_labs(Path(a.labs).resolve())
    if a.command == "run":
        return cmd_run(a, labs)
    if a.command == "report":
        return cmd_report(labs)
    for l in labs.values():
        f = OUT / f"{l['id']}.json"
        if a.names and l["id"].split("-CVE")[0] not in a.names:
            continue
        if a.command == "list":
            print(l["category"], l["cwe"], l["id"], "held out" if l["held_out"] else "", "measured" if f.exists() else "")
        elif f.exists():
            r = json.loads(f.read_text("utf-8"))
            print(f"\n=== {l['id']} {l['cwe']} PoC {'ok' if r['passed'] else 'NOT ok'}, {r['seconds']} s, "
                  f"events {({k: len(v) for k, v in r['events'].items()})}")
            if l["held_out"]:
                print("    held out")
                continue
            c = compare(r, l)
            print("   ", c["level"].upper())
            for k in c["alerts"] + c["events"][:12]:
                print("    +", " | ".join(k)[:260])
            for k in c["both"]:
                print("    =", " | ".join(k)[:200])
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())

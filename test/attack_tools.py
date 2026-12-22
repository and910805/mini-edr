#!/usr/bin/env python3
"""Run two public attack test tools under mini-edr and count what it reports.

Usage: python3 test/attack_tools.py run [falco|atomic|normal|unseen] [--compare] [name ...]
       python3 test/attack_tools.py show [falco|atomic|normal|unseen] [level]   (each test, without the held-out half of Atomic Red Team)
       python3 test/attack_report.py                        (writes ATTACK-TESTS.md from the results of --compare)

  falco    Falco event-generator (Apache-2.0): suspicious actions inside a container
  atomic   Atomic Red Team (MIT): all tests for Linux with sh or bash
  normal   usual servers and package managers: every alert is a false positive
  unseen   others of the kind, measured only after the rules were finished

Every test runs in a new container without network. It is started by a process that counts as
a service, as after an exploit: mini-edr judges what services do, not what an administrator does.
That process is called apache2, a name that the rules of all three products know as a web server.
Harmless commands are run the same way: a temporary file, a command substitution, a program
that is copied and started. The rules that they trigger are not counted, for any test.
Half of Atomic Red Team is held out: measured, but not looked at while rules are written.

With --compare, Falco (all rules of its three rule sets) and Tracee (all signatures) watch the same
containers at the same time. "Falco, default rules" are the alerts of the rules that its image contains.
"""
import collections, hashlib, json, re, subprocess, sys, time, urllib.request
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "test" / "attack-tools"  # raw results, not for the repository
TOOLS = "edr-attack-tools"
RUN = f"edr-tools-{int(time.time())}"
LIMITS = ["--memory", "2g", "--pids-limit", "512", "--cpus", "2"]
SEVERITIES = ["informational", "low", "medium", "high", "critical"]


def docker(*args, check=True, timeout=120):
    r = subprocess.run(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and r.returncode:
        sys.exit(f"docker {' '.join(args)[:200]}\n{r.stdout[-2000:]}")
    return r.stdout


# What every script does. A rule that reports this says nothing about an attack.
HARMLESS = 'echo hello > /tmp/note; cat /tmp/note; cp /tmp/note /tmp/copy; ls -l /tmp /root; grep hello /tmp/copy; echo "$(date)"; sh /tmp/hello.sh; rm /tmp/note /tmp/copy'
# The event-generator copies itself to a folder like this one, and starts the copy, for some of its actions.
COPY = """import os, shutil, subprocess
d = "/tmp/falco-event-generator-syscall-spawned-1"
os.mkdir(d)
shutil.copy("/bin/true", d + "/worker")
subprocess.run([d + "/worker"])
"""


# These actions of the event-generator are about a program that was put there: the rules that COPY triggers do count.
DROPS = ("DropAndExecuteNewBinaryInContainer", "ContainerDriftDetectedChmod", "ContainerDriftDetectedOpenCreate")
# Every product reports this one. Shows that all are ready, and at the end that they still work and have caught up.
CANARY = "cat /etc/shadow > /dev/null; echo x >> /etc/sudoers"


# Normal programs, each started like in its documentation: every alert here is a false positive. (name, image, arguments, network)
NORMAL = [
    ("PostgreSQL, first start", "postgres:17-alpine", ["-e", "POSTGRES_PASSWORD=x"], [], False),
    ("PostgreSQL (Debian), first start", "postgres:18", ["-e", "POSTGRES_PASSWORD=x"], [], False),
    ("MariaDB, first start", "mariadb:11", ["-e", "MARIADB_ROOT_PASSWORD=x"], [], False),
    ("MongoDB, first start", "mongo:7", [], [], False),
    ("Redis", "redis:8-alpine", [], ["redis-server", "--save", "1", "0"], False),
    ("Memcached", "memcached:1.6-alpine", [], [], False),
    ("RabbitMQ", "rabbitmq:4-alpine", [], [], False),
    ("nginx", "nginx:1.29-alpine", [], [], False),
    ("Apache", "httpd:2.4-alpine", [], [], False),
    ("Caddy", "caddy:2-alpine", [], [], False),
    ("WordPress", "wordpress:6-apache", [], [], False),
    ("Gitea, first start", "gitea/gitea:1.26.4", [], [], False),
    ("n8n, first start", "n8nio/n8n:2.27.4", [], [], False),
    ("Grafana", "grafana/grafana:12.0.0", [], [], False),
    ("Docker registry", "registry:3", [], [], False),
    ("npm install", "node:22-slim", [], ["sh", "-c", "mkdir /tmp/a && cd /tmp/a && npm init -y && npm install express esbuild && npm ls"], True),
    ("npm scripts", "node:22-slim", [], ["sh", "-c", "mkdir /tmp/a && cd /tmp/a && npm init -y && npm pkg set scripts.t='node -v' && npm run t"], False),
    ("pip install in a venv", "python:3.13-slim", [], ["sh", "-c", "python3 -m venv /tmp/v && /tmp/v/bin/pip install flask && /tmp/v/bin/pip list"], True),
    ("Python web server", "python:3.13-alpine", [], ["python3", "-m", "http.server"], False),
    ("PHP web server", "php:8.4-cli-alpine", [], ["php", "-S", "127.0.0.1:80", "-t", "/tmp"], False),
    ("Go build", "golang:1.27.5-alpine", [], ["sh", "-c", "mkdir /src && cd /src && go mod init x && echo 'package main; func main() { println(1) }' > a.go && go build -o a && ./a"], False),
]

# The same, but measured only after the rules were finished.
UNSEEN = [
    ("MySQL, first start", "mysql:8.4", ["-e", "MYSQL_ROOT_PASSWORD=x"], [], False),
    ("Valkey", "valkey/valkey:8-alpine", [], [], False),
    ("NATS", "nats:2-alpine", [], [], False),
    ("Traefik", "traefik:v3.3", [], [], False),
    ("Mosquitto", "eclipse-mosquitto:2", [], [], False),
    ("Prometheus", "prom/prometheus:v3.3.0", [], [], False),
    ("InfluxDB, first start", "influxdb:2-alpine", ["-e", "DOCKER_INFLUXDB_INIT_MODE=setup", "-e", "DOCKER_INFLUXDB_INIT_USERNAME=x", "-e", "DOCKER_INFLUXDB_INIT_PASSWORD=xxxxxxxx",
                                                   "-e", "DOCKER_INFLUXDB_INIT_ORG=x", "-e", "DOCKER_INFLUXDB_INIT_BUCKET=x"], [], False),
    ("Ghost", "ghost:5-alpine", ["-e", "NODE_ENV=development"], [], False),
    ("Nextcloud, first start", "nextcloud:31-apache", ["-e", "SQLITE_DATABASE=x", "-e", "NEXTCLOUD_ADMIN_USER=x", "-e", "NEXTCLOUD_ADMIN_PASSWORD=vq3Zk7wPbX"], [], False),
    ("Drupal", "drupal:11-apache", [], [], False),
    ("phpMyAdmin", "phpmyadmin:5-apache", [], [], False),
    ("Adminer", "adminer:5", [], [], False),
    ("Jenkins, first start", "jenkins/jenkins:lts-alpine", [], [], False),
    ("Tomcat", "tomcat:11-jre21-temurin", [], [], False),
    ("Vault", "hashicorp/vault:1.19", ["--cap-add", "IPC_LOCK"], [], False),
    ("composer require", "composer:2", [], ["sh", "-c", "mkdir /tmp/a && cd /tmp/a && composer require -n monolog/monolog"], True),
    ("gem install", "ruby:3.4-alpine", [], ["sh", "-c", "gem install rack sinatra && ruby -e 'require \"sinatra/base\"'"], True),
    ("cargo build", "rust:1-alpine", [], ["sh", "-c", "cargo init /src --name x && cd /src && cargo build && ./target/debug/x"], False),
    ("yarn add", "node:22-alpine", [], ["sh", "-c", "mkdir /tmp/a && cd /tmp/a && yarn init -y && yarn add express && yarn list --depth=0"], True),
    ("Django project", "python:3.13-alpine", [], ["sh", "-c", "pip install django && cd /srv && django-admin startproject x && cd x && python manage.py migrate && python manage.py check"], True),
]


def held_out(guid):
    return hashlib.sha256(guid.encode()).digest()[0] % 2 == 1


def service(shell, command):
    return {"image": TOOLS, "args": ["apache2", "/service.py", shell], "options": ["--network", "none", "-e", f"COMMAND={command}"]}


def tests(tool):
    if tool in ("normal", "unseen"):
        programs = NORMAL if tool == "normal" else UNSEEN
        have = docker("images", "--format", "{{.Repository}}:{{.Tag}}").split()
        for image in {n[1] for n in programs} - set(have):
            docker("pull", "-q", image, timeout=900)
        return [{"id": n, "name": n, "image": image, "args": args, "options": [*opts, "--network", "bridge" if net else "none"], "seconds": 40} for n, image, opts, args, net in programs]
    if tool == "falco":
        # It leaves out many actions unless it is the first process of the container, so the service becomes the tool.
        run = lambda n: {"image": TOOLS, "args": ["apache2", "-c", "import os, sys; os.execvp(sys.argv[1], sys.argv[1:])", "event-generator", "run", "--all", "--sleep", "0", f"^{re.escape(n)}$"]}
        names = docker("run", "--rm", "--network", "none", TOOLS, "event-generator", "list", "--all").split()
        return [{"id": n, "name": n[8:], **run(n)} for n in names if n.startswith("syscall.")] + \
               [{"id": "control", "name": "helper.DoNothing", **run("helper.DoNothing")}, {"id": "control", "name": "copy", "image": TOOLS, "args": ["apache2", "-c", COPY]}]
    found = json.loads(docker("run", "--rm", "--network", "none", TOOLS, "python3", "/atomic.py", "list"))
    control = [{"id": "control", "name": s, "image": TOOLS, "args": ["sh", "-c", 'cd /tmp; echo "echo hello" > hello.sh; COMMAND=$1 exec apache2 /service.py $0', s, HARMLESS]} for s in ("sh", "bash")]
    return [{**t, "image": TOOLS, "args": ["python3", "/atomic.py", t["id"]]} for t in found] + control


def one(numbered):
    i, t = numbered
    name = f"{RUN}-{i}"
    try:
        cid = docker("run", "-d", "--name", name, *LIMITS, *t.get("options", ["--network", "none"]), t["image"], *t["args"]).strip()[:12]
        try:
            code = docker("wait", name, check=False, timeout=t.get("seconds", 90)).strip()
        except subprocess.TimeoutExpired:
            docker("kill", name, check=False)
            code = "timeout"
        return {**t, "container": cid, "exit": code, "output": docker("logs", "--tail", "30", name)[-1500:]}
    finally:
        docker("rm", "-f", "-v", name, check=False)


# --- the sensors: how to start them, and how to read their alerts ---------------------------

def seconds(text):
    """"2026-01-02T03:04:05.123456Z" as seconds since 1970."""
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def sensor_image():
    return json.loads(docker("compose", "-f", str(ROOT / "compose.yaml"), "config", "--format", "json"))["services"]["mini-edr"]["image"]


def start_mini(name):
    docker("compose", "-f", str(ROOT / "compose.yaml"), "-f", str(ROOT / "test" / "compose.yaml"), "run", "-d", "--name", name,
           "mini-edr", "-alerts-only=false")
    return '"ready"'


FALCO_RULES = {"incubating": "falco-incubating-rules-6.0.1", "sandbox": "falco-sandbox-rules-6.2.0"}


FALCO = ["-o", "json_output=true", "-o", "webserver.enabled=false", "-o", "syslog_output.enabled=false", "-o", "syscall_event_drops.threshold=0"]


def falco_rules():
    """The two other rule sets of the project, as downloaded from there."""
    rules = OUT / "falco-rules"
    rules.mkdir(parents=True, exist_ok=True)
    for kind, tag in FALCO_RULES.items():
        f = rules / f"falco-{kind}_rules.yaml"
        if not f.exists():
            with urllib.request.urlopen(f"https://raw.githubusercontent.com/falcosecurity/rules/{tag}/rules/{f.name}", timeout=60) as r:
                f.write_bytes(r.read())
    return ["-v", f"{rules}:/etc/falco/rules.d:ro"]


def start_falco(name, extra=True):
    """The official image, set up as in its documentation, but without network. It reports every rule that fits, not only
    the first, and with extra also those of the other rule sets, with the ones that are switched off by default."""
    docker("run", "-d", "--name", name, "--network", "none", "--cap-drop", "ALL", *sum((["--cap-add", c] for c in ("SYS_ADMIN", "SYS_PTRACE", "SYS_RESOURCE", "BPF", "PERFMON")), []),
           "-v", "/var/run/docker.sock:/host/var/run/docker.sock:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro",
           *(falco_rules() if extra else []), *LOGS, "falcosecurity/falco:0.45.2", "falco", *FALCO,
           *(["-o", "rule_matching=all", "-o", "rules[].enable.rule=*"] if extra else []))
    return "One ring buffer"


def falco_maturity():
    """{rule: "stable", "incubating" or "sandbox", with " (off)" if it is not enabled by default}"""
    text = docker("run", "--rm", "--network", "none", *falco_rules(), "falcosecurity/falco:0.45.2", "falco", "-L", *FALCO[:2])
    rules = json.loads(next(l for l in text.splitlines() if l.startswith('{"lists"')))["rules"]
    return {r["info"]["name"]: next(t[9:] for t in r["info"]["tags"] if t.startswith("maturity_")) + ("" if r["info"]["enabled"] else " (off)") for r in rules}


def start_tracee(name):
    """The official image with all its signatures. Only the capabilities it needs, and no access to Docker: its signatures do not use the names of containers."""
    docker("run", "-d", "--name", name, "--network", "none", "--pid", "host", "--cgroupns", "host", "--cap-drop", "ALL",
           *sum((["--cap-add", c] for c in ("SYS_ADMIN", "SYS_PTRACE", "SYS_RESOURCE", "BPF", "PERFMON", "NET_ADMIN", "SYSLOG", "DAC_READ_SEARCH")), []),
           "-v", "/etc/os-release:/etc/os-release-host:ro", *LOGS, "aquasec/tracee:0.24.1", "--output", "json", "--events", "signatures", "--capabilities", "bypass=true")
    return None


def read_falco(e):
    if e["rule"].startswith("Falco internal"):  # lost events
        return None, {"type": "lost", "rule": e["rule"], "fields": e["output_fields"], "at": 0}
    level = {"Emergency": "high", "Alert": "high", "Critical": "high", "Error": "high", "Warning": "high", "Notice": "medium"}.get(e["priority"], "low")
    return e["output_fields"].get("container.id"), {"type": "alert", "rule": e["rule"], "severity": level, "attack": [t for t in e.get("tags") or [] if re.match(r"T\d{4}", t)],
                                                    "at": e["output_fields"]["evt.time.iso8601"] / 1e9}


def read_tracee(e):
    p = (e.get("metadata") or {}).get("Properties") or {}
    level = {0: "low", 1: "low", 2: "medium", 3: "high", 4: "high"}[int(p.get("Severity", 0))]
    return (e.get("container") or {}).get("id") or e.get("containerId"), {"type": "alert", "rule": p.get("signatureName") or e["eventName"], "severity": level,
                                                                       "attack": [p["external_id"]] if p.get("external_id") else [], "at": e["timestamp"] / 1e9}


LOGS = ["--log-opt", "max-size=2g", "--log-opt", "max-file=1"]
OTHERS = {"Falco": (start_falco, read_falco), "Tracee": (start_tracee, read_tracee)}


def canary(boxes, limit):
    """Waits until every sensor reports CANARY."""
    name, waiting, end = f"{RUN}-canary", dict(boxes), time.time() + limit
    while waiting and time.time() < end:
        since = str(int(time.time()) - 1)
        t = service("sh", CANARY)
        cid = docker("run", "-d", "--name", name, *t["options"], t["image"], *t["args"]).strip()[:12]
        try:
            for _ in range(20):
                waiting = {k: box for k, box in waiting.items() if not any(cid in line and ("priority" in line or "eventName" in line or '"alert"' in line)
                                                                         for line in docker("logs", "--since", since, box).splitlines())}
                if not waiting:
                    return
                time.sleep(0.5)
        finally:
            docker("rm", "-f", "-v", name, check=False)
    for k, box in waiting.items():
        print(k, "does not report:", docker("logs", "--tail", "20", box, check=False)[-1500:])
    sys.exit("not all sensors work")


def cmd_run(tool, names, compare):
    docker("build", "-q", "-t", TOOLS, str(ROOT / "test" / "tools"), timeout=900)
    todo = [t for t in tests(tool) if not names or t["id"] == "control" or t["name"] in names or t["id"] in names or t.get("technique") in names]
    sensors = {"mini-edr": start_mini, **({k: v[0] for k, v in OTHERS.items()} if compare else {})}
    boxes = {k: f"{RUN}-{k.lower()}" for k in sensors}
    records, others = collections.defaultdict(list), {k: collections.defaultdict(list) for k in sensors if k in OTHERS}
    OUT.mkdir(exist_ok=True)
    build = docker("image", "inspect", "-f", "{{.Id}}", sensor_image()).strip()[7:19]
    try:
        for k, start in sensors.items():
            ready = start(boxes[k])
            for _ in range(300):
                if ready and ready in docker("logs", boxes[k]):
                    break
                time.sleep(0.1)
        canary(boxes, 90)
        t = time.time()
        with ThreadPoolExecutor(12) as ex:
            results = list(ex.map(one, enumerate(todo)))
        took = time.time() - t
        canary(boxes, 90)
        other_lost = {}
        for k, box in boxes.items():
            docker("stop", box)
            raw = OUT / f"{tool}-{k}.log"
            with open(raw, "wb") as f, open(raw.with_suffix(".err"), "wb") as err:
                subprocess.run(["docker", "logs", box], stdout=f, stderr=err)
            for line in open(raw, "rb"):
                if not line.startswith(b"{"):
                    continue
                e = json.loads(line)
                if k in OTHERS:
                    if "priority" in e or "eventName" in e:
                        cid, a = OTHERS[k][1](e)
                        others[k][(cid or "")[:12]].append(a)
                elif e["type"] == "stats":
                    stats = e
                elif e["type"] != "ready":
                    records[e.get("container")].append(e)
            if k in OTHERS:
                text = raw.with_suffix(".err").read_text("utf-8", errors="replace")
                other_lost[k] = [a for a in others[k][""] if a["type"] == "lost"] + re.findall(r"(?i).*(?:event drop detected: [1-9]|lost [1-9]\d* events|canceled).*", text)
    finally:
        docker("rm", "-f", "-v", *boxes.values(), check=False)
    for r in results:
        mine = records[r["container"]]
        if tool == "atomic":  # only what comes after the start of the service, which waits a second before
            start = next((i for i, e in enumerate(mine) if e["type"] == "exec" and "/service.py" in e.get("args", [])), len(mine) - 1)
            began = seconds(mine[start]["time"]) - 0.5 if mine else 0  # the clocks of the products can differ a little
            mine = mine[start + 1:]
        else:
            began = 0
        r["build"], r["events"], r["records"] = build, len(mine), [e for i, e in enumerate(mine) if i < 3000 or e["type"] == "alert"]
        r["others"] = {k: [a for a in v[r["container"]] if a["at"] >= began] for k, v in others.items()}
    f = OUT / f"{tool}.json"
    if names and f.exists():
        new = {(r["id"], r["name"]) for r in results}
        results += [r for r in json.loads(f.read_text("utf-8"))["results"] if (r["id"], r["name"]) not in new]
    f.write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "stats": stats, "others_lost": other_lost, "falco_rules": falco_maturity() if compare else {}, "results": results},
                            ensure_ascii=False), "utf-8")
    print(f"{tool}: {len(todo)} tests in {took:.0f} s, {stats['events']} events, {stats['lost']} lost {stats.get('lost_by_kind', '')}",
          *(f"{k}: {sum(len(a) for c, a in v.items() if c)} alerts, {len(other_lost[k])} messages about lost events" for k, v in others.items()), flush=True)


# ATT&CK gave some techniques new numbers in 2026. Falco and Tracee still use the old ones.
RENUMBERED = {"T1562": "T1685", "T1562.001": "T1685", "T1562.003": "T1690", "T1562.004": "T1686", "T1562.012": "T1685", "T1070.001": "T1685", "T1070.002": "T1685.006"}
LEVELS = ["high", "medium", "low", "event", "none"]


def numbers(t):
    """The old and the new number of a technique, without the part after the point. T1070 was split up."""
    return {RENUMBERED.get(t, t).split(".")[0], t.split(".")[0], *(["T1070"] if t.startswith("T1685.") else [])} - {""}


# What is compared: a product, or some of its rules.
MINI, FALCO_DEFAULT, FALCO_ALL, TRACEE = "mini-edr", "Falco, default rules", "Falco, all rules", "Tracee"
VIEWS = {MINI: MINI, FALCO_DEFAULT: "Falco", FALCO_ALL: "Falco", TRACEE: "Tracee"}


def alerts_of(r, view, falco_rules):
    if view == MINI:
        return [{**e, "rule": e["rule"] if e["rule"].startswith("EDR") else "Sigma: " + e["reason"]} for e in r["records"] if e["type"] == "alert"]
    return [e for e in r["others"].get(VIEWS[view], []) if e["type"] == "alert" and (view != FALCO_DEFAULT or falco_rules[e["rule"]] == "stable")]


def judge(tool):
    """Adds to every result: ran, held_out, and for each view the alerts, the level and whether the technique is right."""
    data = json.loads((OUT / f"{tool}.json").read_text("utf-8"))
    measured = set().union(*(r["others"] for r in data["results"]))
    if missing := [r["name"] for r in data["results"] if set(r["others"]) != measured]:
        sys.exit(f"{tool}: these were measured without all products, run them again with --compare: {missing}")
    if len(builds := {r["build"] for r in data["results"]}) > 1:
        sys.exit(f"{tool}: results of different builds: {builds}")
    views = [v for v, product in VIEWS.items() if product == MINI or product in measured]
    control = {v: {} for v in views}  # the rules that harmless commands trigger, with the names of the commands
    for r in data["results"]:
        for v in views if r["id"] == "control" else []:
            for e in alerts_of(r, v, data["falco_rules"]):
                control[v].setdefault(e["rule"], set()).add(r["name"])
    out = []
    for r in data["results"]:
        if r["id"] == "control":
            continue
        code = re.search(r"^EXIT (-?\d+)$", r["output"], re.M)
        r["held_out"], r["succeeded"] = False, bool(code) and code[1] == "0"
        if tool in ("normal", "unseen"):
            r["ran"] = r["exit"] in ("0", "timeout")
        elif tool == "falco":
            # Skipped by the tool: needs a privileged container, or is not meant for containers.
            r["ran"] = not re.search(r"action skipped|operation not permitted|not found in \$PATH", r["output"])
        else:
            # Not counted if a requirement or a program is missing (126, 127), or the command is wrong for this shell (2).
            # A command that ran and failed counts: without network, or because the container does not allow it.
            r["ran"], r["held_out"] = bool(code) and code[1] not in ("2", "126", "127"), held_out(r["id"])
        r["by"] = {}
        for v in views:
            mine = [e for e in alerts_of(r, v, data["falco_rules"]) if not control[v].get(e["rule"], set()) - ({"copy"} if r["name"] in DROPS else set())]
            alerts = {}
            for e in mine:
                alerts[e["rule"]] = max(alerts.get(e["rule"], "informational"), e["severity"], key=SEVERITIES.index)
            top = max(alerts.values(), key=SEVERITIES.index, default=None)
            level = {"critical": "high", "informational": "low"}.get(top, top) or "none"
            if level == "none" and v == MINI and ([e for e in r["records"] if e["type"] not in ("alert", "exec")] or [e for e in r["records"] if e["type"] == "exec"][1:]):
                level = "event"
            match = any(numbers(a) & numbers(r.get("technique", "")) for e in mine if e["severity"] not in ("informational", "low") for a in e.get("attack") or [])
            r["by"][v] = {"alerts": alerts, "level": level, "match": match, "any": any(e["severity"] in ("medium", "high", "critical") for e in alerts_of(r, v, data["falco_rules"]))}
        out.append(r)
    return data, out, control


def parts(out):
    """The tests in groups: those that could be looked at, and the held-out ones, of which some are about a technique that the first group does not have."""
    shown, hidden = [r for r in out if not r["held_out"]], [r for r in out if r["held_out"]]
    known = {r.get("technique", "").split(".")[0] for r in shown}
    return {"shown": shown, "held out": hidden, "held out, technique not in the shown part": [r for r in hidden if r["technique"].split(".")[0] not in known]}


def cmd_show(tool, only=""):
    """Every test that is not held out, and the totals."""
    data, out, control = judge(tool)
    for k, rules in control.items():
        print(f"not counted for {k}:", *sorted(rules), sep="\n  ")
    products = list(control)
    print("lost:", data["others_lost"])
    for r in sorted(out, key=lambda r: (r.get("technique", ""), r["name"])):
        if not r["held_out"] and only in ("", r["by"]["mini-edr"]["level"]):
            print(f"{r.get('technique', ''):10}{'' if r['ran'] else 'FAILED '}{r['name'][:90]}")
            for k in products:
                b = r["by"][k]
                print(f"    {k:21}{b['level']:7}{'=' if b['match'] else ' '} " + ", ".join(f"{a} [{v}]" for a, v in sorted(b["alerts"].items()))[:260])
    print(data["stats"])
    for name, part in parts(out).items():
        ran = [r for r in part if r["ran"]]
        for k in products if ran else []:
            n = collections.Counter(r["by"][k]["level"] for r in ran)
            print(f"{name:42} {len(part)} tests, {len(ran)} ran  {k:21} medium or high {n['high'] + n['medium']:4} = {(n['high'] + n['medium']) / len(ran):4.0%}   {dict((l, n[l]) for l in LEVELS)}  "
                  f"right technique {sum(r['by'][k]['match'] for r in ran)}")


if __name__ == "__main__":
    compare = "--compare" in sys.argv
    argv = [a for a in sys.argv if a != "--compare"]
    cmd, tool = argv[1], (argv[2:] or [""])[0]
    if cmd == "run":
        for t in [tool] if tool else ["falco", "atomic", "normal", "unseen"]:
            cmd_run(t, argv[3:], compare)
    elif cmd == "show":
        cmd_show(tool, *argv[3:4])
    else:
        sys.exit(__doc__)

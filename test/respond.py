#!/usr/bin/env python3
"""Test of pausing, releasing and ending programs, with real attacks in containers without network.

Usage: python3 test/respond.py
Whether a program goes on is seen from a file that it keeps writing to, not from what the sensor says.
"""
import http.server, json, os, re, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = f"edr-respond-{int(time.time())}"
IMAGE = "python:3.13-alpine"
failed, lost = [], None

# The service answers its users all the time. It starts what stands in /tmp/do.
SERVICE = """
import os, subprocess, time
n = 0
while True:
    n += 1
    open('/tmp/served', 'w').write(str(n))
    if os.path.exists('/tmp/do'):
        command = open('/tmp/do').read()
        os.remove('/tmp/do')
        subprocess.Popen(command, shell=True)
    time.sleep(0.05)
"""
# An intruder's shell: looks around, and stays. The loop counts for as long as it runs.
INTRUDER = "id; (i=0; while :; do i=$((i+1)); echo $i > /tmp/intruder; sleep 0.05; done) & wait"


def docker(*args, check=True, **more):
    r = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", timeout=120, **more)
    if check and r.returncode:
        sys.exit(f"docker {' '.join(args)[:200]}\n{r.stdout}{r.stderr}")
    return r.stdout.strip()


def check(name, ok, seen=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {seen}"), flush=True)
    if not ok:
        failed.append(name)


class Victim:
    def __init__(self, name):
        self.name = f"{RUN}-{name}"
        docker("run", "-d", "--name", self.name, "--network", "none", "--memory", "128m", IMAGE, "python3", "-c", SERVICE)
        self.id = docker("inspect", "-f", "{{.Id}}", self.name)
        time.sleep(1)

    def attack(self, command=INTRUDER):
        docker("exec", "-i", self.name, "sh", "-c", "cat > /tmp/new && mv /tmp/new /tmp/do", input=command)

    def runs(self, what):
        """whether the number in the file still grows"""
        read = lambda: docker("cp", f"{self.name}:/tmp/{what}", "-", check=False, errors="replace")
        first = read()
        time.sleep(0.7)
        return first != read()


class Sensor:
    def __init__(self, *options, volume=None, caps=("BPF", "PERFMON", "KILL")):
        self.volume = volume or f"{RUN}-state"
        self.name = f"{RUN}-sensor"
        docker("run", "-d", "--name", self.name, "--pid", "host", "--network", "none", "--read-only", "--cap-drop", "ALL", *[x for c in caps for x in ("--cap-add", c)],
               "--security-opt", "no-new-privileges:true", "--group-add", "65532", "-v", f"{self.volume}:/state", "mini-edr", "-alerts-only", "-state=/state", "-state-group=65532", *options)
        for _ in range(100):
            if '"type":"ready"' in docker("logs", self.name):
                return
            time.sleep(0.1)
        sys.exit("the sensor did not start: " + subprocess.run(["docker", "logs", self.name], capture_output=True, text=True).stderr)

    def ctl(self, *args):
        r = subprocess.run(["docker", "exec", self.name, "/mini-edr", "ctl", *args], capture_output=True, text=True, encoding="utf-8")
        return r.stdout + r.stderr

    def lines(self, kind):
        return [r for r in map(json.loads, docker("logs", self.name).splitlines()) if r["type"] == kind]

    def wait(self, test, seconds=5):
        """the first response line that passes the test"""
        for _ in range(seconds * 10):
            for r in self.lines("response"):
                if test(r):
                    return r
            time.sleep(0.1)
        return {}

    def stop(self):
        docker("rm", "-f", self.name)


def paused(v):
    return lambda r: r["action"] == "paused" and any(a["alert_id"] == r.get("alert_id") and a["container"] == v.id[:12] for a in s.lines("alert"))


hits = []


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        hits.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(503 if len(hits) == 1 else 200)  # the first try fails: it has to be sent again
        self.end_headers()

    def log_message(self, *_):
        pass


def page(port, key, path, body=None):
    q = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body and json.dumps(body).encode(), headers={"Authorization": "Bearer " + key} if key else {})
    try:
        with urllib.request.urlopen(q, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


if others := docker("ps", "--format", "{{.Names}}").split():
    sys.exit(f"stop {', '.join(others)} first: this test pauses what looks like an attack, in any container")
try:
    print("A program is paused, released and ended", flush=True)
    a, b = Victim("a"), Victim("b")
    s = Sensor("-hold=program")
    a.attack()
    h = s.wait(paused(a))
    check("the intruder is paused", h and not a.runs("intruder"), h)
    check("the service goes on", a.runs("served"))
    check("so does another container", b.runs("served"))
    check("status shows it", "paused: 1" in (t := s.ctl("status")) and "python3 > sh" in t, t)
    n = str(h.get("hold"))
    check("released, it goes on", "done" in (t := s.ctl("release", n)) and a.runs("intruder"), t)
    b.attack()
    n = str(s.wait(paused(b)).get("hold"))
    s.ctl("kill", n)
    time.sleep(0.5)
    check("ended, it is gone, and the service goes on", not b.runs("intruder") and b.runs("served") and "sleep 0.05" not in docker("top", b.name))
    check("ended twice", "nothing with the number" in s.ctl("kill", n))

    print("The intruder resumes itself", flush=True)
    c = Victim("c")
    # Another program of the same user does it, from the first moment on and all the time.
    docker("exec", "-d", c.name, "sh", "-c", "while [ ! -e /tmp/stop ]; do pkill -CONT -f 'sleep|while'; sleep 0.02; done")
    c.attack("id; (while :; do echo $((i=i+1)) > /tmp/intruder; sleep 0.05; done) & exec sleep 60")
    h = s.wait(paused(c))
    r = s.wait(lambda r: r["action"] == "resumed" and r["hold"] == h.get("hold"))
    docker("exec", c.name, "touch", "/tmp/stop")
    time.sleep(1.5)
    runs = c.runs("intruder")
    check("it is paused again, and that is reported", r and not runs, (runs, s.lines("response")))
    s.ctl("kill", str(h.get("hold")))

    print("False alarm", flush=True)
    d = Victim("d")
    d.attack("whoami; sleep 30")
    h = s.wait(paused(d))
    t = s.ctl("release", str(h.get("hold")), "-allow", "-why", "health check")
    count = lambda: len([x for x in s.lines("alert") if x["container"] == d.id[:12] and x["rule"] == h.get("by")])
    before = count()
    d.attack("whoami; sleep 31")
    time.sleep(1.5)
    check("the same command raises no alert any more", "done" in t and before == 1 and count() == 1, (t, before, count()))
    t = s.ctl("status")
    check("the exception is listed", "allowed: " in t and "health check" in t, t)

    print("The sensor is restarted", flush=True)
    e = Victim("e")
    e.attack()
    h = s.wait(paused(e))
    docker("stop", s.name)
    t = subprocess.run(["docker", "logs", s.name], capture_output=True, text=True, encoding="utf-8").stderr
    check("the sensor says that something stays paused", "stay paused" in t, t[-300:])
    s.stop()
    check("without the sensor it stays paused", h and not e.runs("intruder"), h)
    s = Sensor("-hold=program")
    d.attack("whoami; sleep 32")
    time.sleep(1.5)
    check("the exception still holds", not [x for x in s.lines("alert") if x["container"] == d.id[:12] and x["severity"] == "high"])
    t = s.ctl("release", str(h.get("hold")), "-allow")
    check("what was paused before can be released, as a false alarm too", "done" in t and e.runs("intruder") and "allowed: 2" in s.ctl("status"), t + s.ctl("status"))
    seen = [x["alert_id"] for x in s.lines("alert")]
    check("no number of an alert comes twice", seen and min(seen) > h["alert_id"], (seen, h))
    t = s.ctl("forget", "2") + s.ctl("forget", "1")
    d.attack("whoami; sleep 33")
    check("without the exception the alert is back", s.wait(paused(d)), t)

    print("A whole container", flush=True)
    t = s.ctl("pause", e.id[:12])
    check("everything in it stops", not e.runs("served") and not e.runs("intruder"), t)
    check("others go on", b.runs("served"))
    n = str(s.wait(lambda r: r["action"] == "paused" and r["scope"] == "container").get("hold"))
    s.ctl("release", n)
    check("released, it goes on", e.runs("served") and e.runs("intruder"))
    f = Victim("f")
    docker("exec", f.name, "sh", "-c", "mkdir -p /etc/cron.d")
    f.attack("(id; exec sleep 60) &")
    s.wait(paused(f))

    print("The page and the notifications", flush=True)
    hook = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Receiver)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    docker("run", "-d", "--name", f"{RUN}-console", "--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--add-host", "host.docker.internal:host-gateway",
           "-p", "127.0.0.1::8470", "-v", f"{RUN}-state:/state:ro", "-v", "/data", "-e", f"MINI_EDR_WEBHOOK=http://host.docker.internal:{hook.server_port}/secret", "mini-edr", "console")
    port = docker("port", f"{RUN}-console", "8470").rsplit(":", 1)[1]
    log = lambda: subprocess.run(["docker", "logs", f"{RUN}-console"], capture_output=True, text=True, encoding="utf-8").stderr
    time.sleep(1.5)
    key = re.search(r"#key=(\w+)", log()).group(1)
    check("the page needs the key only for data", page(port, "", "/")[0] == 200 and page(port, "", "/api/rules/en")[0] == 401 and page(port, "x", "/api/do", {"do": "status"})[0] == 401)
    g = Victim("g")
    g.attack()
    h = s.wait(paused(g))
    code, text = page(port, key, "/api/do", {"do": "status"})
    check("it shows what is paused", code == 200 and any(x["hold"] == h.get("hold") for x in json.loads(text)["status"]["holds"]), text[:300])
    code, text = page(port, key, "/api/do", {"do": "release", "hold": h.get("hold")})
    check("it can release", json.loads(text)["ok"] and g.runs("intruder"), text)
    for _ in range(300):
        if len(hits) >= 2 and any(g.id[:12] in x[1]["text"] for x in hits[1:]):
            break
        time.sleep(0.1)
    text = "\n".join(x[1]["text"] for x in hits[1:])
    check("the notification names the alert and what was done", len(hits) >= 2 and g.id[:12] in text and "PAUSED" in text and "EDR-003" in text, hits[:3])
    check("the address of the receiver is not logged, and the command line not sent", "secret" not in log() and "intruder" not in json.dumps(hits), log())

    lost = int(re.search(r"(\d+) of \d+ events lost", s.ctl("status")).group(1))

    print("Without the permission", flush=True)
    s.stop()
    r = subprocess.run(["docker", "run", "--rm", "--pid", "host", "--network", "none", "--cap-drop", "ALL", "--cap-add", "BPF", "--cap-add", "PERFMON", "-v", f"{RUN}-state:/state", "mini-edr", "-state=/state", "-hold=program"],
                       capture_output=True, text=True, timeout=60)
    check("the sensor says what is missing", r.returncode and "CAP_KILL" in r.stderr, r.stderr)
    code, text = page(port, key, "/api/do", {"do": "status"})
    check("the page says that the sensor is gone", code == 502, text)
finally:
    names = docker("ps", "-aq", "--filter", f"name={RUN}").split()
    if names:
        docker("rm", "-f", "-v", *names)
    docker("volume", "rm", "-f", f"{RUN}-state")
print(f"{lost} events lost, load of other programs included")
print("[FAIL] " + ", ".join(failed) if failed else "[PASS]")
sys.exit(bool(failed))

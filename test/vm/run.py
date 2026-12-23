#!/usr/bin/env python3
"""Runs inside a small virtual machine, started by test/kernels.py: attacks in container-like
cgroups while mini-edr watches. Needs no Docker, because the point is the kernel."""
import ctypes, hashlib, json, os, platform, resource, signal, subprocess, sys, time

sys.path.insert(0, "/vm")
import cases

libc = ctypes.CDLL(None, use_errno=True)
CMDLINE = dict(a.split("=", 1) for a in open("/proc/cmdline").read().split() if "=" in a)
CGROUP = CMDLINE.get("edr_cgroup", "2")
LOG = "/run/edr.log"
OUTER = "/sys/fs/cgroup/unified/docker/" + "0" * 64
CAP_KILL, CAP_SYS_ADMIN, CAP_SYS_RESOURCE, CAP_PERFMON, CAP_BPF = 5, 21, 24, 38, 39


def mount(kind, where, options=None):
    os.makedirs(where, exist_ok=True)
    subprocess.run(["mount", "-t", kind, *(["-o", options] if options else []), kind, where], check=True)


def setup():
    mount("tmpfs", "/dev/shm")
    mount("tmpfs", "/run")
    if CGROUP in "1H":
        mount("tmpfs", "/sys/fs/cgroup")
        mount("cgroup", "/sys/fs/cgroup/pids", "pids")
        base = "/sys/fs/cgroup/pids/docker"
        if CGROUP == "H":  # both versions at once, as systemd sets it up. Everything is also in an outer container there
            mount("cgroup2", "/sys/fs/cgroup/unified")
            os.makedirs(OUTER)
    else:
        mount("cgroup2", "/sys/fs/cgroup")
        base = "/sys/fs/cgroup/docker"
    os.makedirs(base)
    subprocess.run(["ip", "link", "set", "lo", "up"])
    subprocess.run(["ip", "addr", "add", "192.0.2.2/24", "dev", "lo"])
    return base


def sensor_rights(*more):
    """Only the capabilities of compose.yaml. A program started by root gets what is left in the bounding set."""
    last = int(open("/proc/sys/kernel/cap_last_cap").read())
    keep = {CAP_BPF, CAP_PERFMON} if last >= CAP_BPF else {CAP_SYS_ADMIN, CAP_SYS_RESOURCE}
    keep.update(more)
    if "edr_admin" in CMDLINE:
        keep.add(CAP_SYS_ADMIN)
    for c in range(last + 1):
        if c not in keep and libc.prctl(24, c, 0, 0, 0):  # PR_CAPBSET_DROP
            os._exit(97)
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY,) * 2)


def container_id(name):
    return hashlib.sha256(name.encode()).hexdigest()


def container(base, name, command, below=""):
    """Starts a program in a cgroup named like that of a container, or below it."""
    cid = container_id(name)
    path = f"{base}/{cid}{below}"
    os.makedirs(path, exist_ok=True)

    def enter():
        open(f"{path}/cgroup.procs", "w").write("0")
        if CGROUP == "H":
            open(f"{OUTER}/cgroup.procs", "w").write("0")
    return cid[:12], subprocess.Popen(command, preexec_fn=enter, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def watch(*flags, rights=()):
    """Starts the sensor and waits until it watches."""
    with open(LOG, "w") as log, open("/run/err", "w") as err:
        sensor = subprocess.Popen(["/vm/mini-edr", *flags], stdout=log, stderr=err, preexec_fn=lambda: sensor_rights(*rights))
    for _ in range(600):
        if sensor.poll() is not None:
            return None
        if '"ready"' in open(LOG).read():
            return sensor
        time.sleep(0.2)


def finish(sensor):
    time.sleep(1.5)
    sensor.send_signal(signal.SIGINT)
    sensor.wait(20)
    return [json.loads(line) for line in open(LOG)]


def pause(base):
    """What an intruder runs is paused, released and ended, and the service goes on. Seen from files that both write to all the time."""
    os.makedirs("/run/state")
    sensor = watch("-alerts-only", "-state", "/run/state", "-hold", "program", rights=[CAP_KILL])
    if not sensor:
        return {"the sensor starts": False}
    ctl = lambda *a: subprocess.run(["/vm/mini-edr", "ctl", "-state", "/run/state", *a], capture_output=True, text=True).stdout
    size = lambda name: os.path.getsize(name) if os.path.exists(name) else 0

    def runs(name):
        before = size(name)
        time.sleep(2)
        return size(name) > before
    cid, p = container(base, "pause", ["python3", "-c", """import subprocess, time
subprocess.Popen(['sh', '-c', 'id; while :; do echo >> /run/intruder; sleep 0.1; done'])
while True: open('/run/served', 'a').write('x'); time.sleep(0.1)"""])
    for _ in range(100):
        if "paused: 1" in ctl("status"):
            break
        time.sleep(0.2)
    out = {"paused": not runs("/run/intruder"), "the service goes on": runs("/run/served"),
           "released": "1 released" in ctl("release", "all") and runs("/run/intruder"),
           "container paused": "done" in ctl("pause", cid) and not runs("/run/intruder") and not runs("/run/served"),
           "ended": "done" in ctl("kill", "2") and p.wait(20) == -signal.SIGKILL and not runs("/run/intruder")}
    finish(sensor)
    return out


def main():
    base = setup()
    result = {"last_cap": int(open("/proc/sys/kernel/cap_last_cap").read()), "kernel": platform.release(), "arch": platform.machine(), "cgroup": CGROUP, "cases": {}}
    # Already running when the sensor starts. Its arguments are read in another way than those of new programs.
    early = "import os, subprocess, time\nwhile not os.path.exists('/run/go'): time.sleep(0.1)\nsubprocess.run(['id'])"
    first, p_first = container(base, "early", ["python3", "-c", early])
    # The same from a cgroup whose name looks like an ID, but is none. And by a child that has moved to a
    # cgroup so far below that only its parent tells where it belongs.
    odd, p_odd = container(base, "odd", ["python3", "-c", early], "/" + "A" * 65)
    deep = f"{base}/{container_id('far')}" + "/x" * 24
    os.makedirs(deep)
    far, p_far = container(base, "far", ["python3", "-c", f"import os\nif os.fork(): os.wait(); os._exit(0)\nopen('{deep}/cgroup.procs', 'w').write('0')\n" + early])
    if CGROUP == "H":  # there, the search goes on in version 2, where everything is in the outer container
        far = "0" * 12
    time.sleep(1)
    sensor = watch("-intel", "/vm/intel")
    result["errors"] = open("/run/err").read()[-3000:]
    if not sensor:
        result["started"] = False
        print("RESULT " + json.dumps(result))
        return
    result["started"] = True
    ids = {}
    for name, code, want in cases.CASES:
        cases.clean()
        ids[name], p = container(base, name, ["python3", "-c", code])
        try:
            out = p.communicate(timeout=60)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = "timeout"
        result["cases"][name] = {"worked": "EXPLOITED" in out, "want": sorted(want), "out": "" if "EXPLOITED" in out else out[-300:]}
    open("/run/go", "w").close()
    for p in (p_first, p_odd, p_far):
        p.communicate(timeout=60)
    log = finish(sensor)
    result["errors"] = open("/run/err").read()[-3000:]
    for name, cid in ids.items():
        c = result["cases"][name]
        c["got"] = sorted({f"{r['rule']} {r['severity']}" for r in log if r.get("container") == cid and r["type"] == "alert" and r["rule"].startswith("EDR")})
        c["ok"] = c["worked"] and set(c["want"]) <= set(c["got"])
    result["early"] = all(any(r.get("container") == c and r.get("rule") == "EDR-003" for r in log) for c in (first, odd, far))
    result["early_args"] = any(r.get("container") == first and r.get("parent_args", [])[:2] == ["python3", "-c"] for r in log)
    result["early_seen"] = [any(r.get("container") == c for r in log) for c in (first, odd, far)]
    result["kprobes"] = "kprobes" in result["errors"]
    result["types"] = sorted({r["type"] for r in log})
    result["relative"] = sorted({r["exe"] for r in log if r["type"] == "exec" and not r["exe"].startswith("/")})
    result["renames"] = sorted({f"{r['from']} {r['path']}" for r in log if r["type"] == "rename" and "__pycache__" not in r["path"]})
    result["ready"], result["stats"] = log[0], log[-1]
    if "edr_log" in CMDLINE:
        print(open(LOG).read())
    # A computer without containers: the same service, outside any container cgroup.
    sensor, seen = watch("-host", "-alerts-only"), []
    if sensor:
        subprocess.run(["python3", "-c", "import os; os.system('id; true')"], stdout=subprocess.DEVNULL)
        seen = finish(sensor)
    result["host"] = any(r.get("rule") == "EDR-003" and "container" not in r and r["chain"].endswith("python3 > sh > id") for r in seen)
    result["pause"] = pause(base)
    print("RESULT " + json.dumps(result))


try:
    main()
except BaseException as e:
    import traceback
    traceback.print_exc()
    print("RESULT " + json.dumps({"started": False, "errors": repr(e)}))

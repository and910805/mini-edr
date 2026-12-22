#!/usr/bin/env python3
"""Cost of the sensor: time 4000 program starts, 20000 files opened for writing and
100000 for reading, without a sensor and with each one, in turn.

Usage: python3 test/bench.py [rounds] [--compare]

Each program starts with a different argument, as in real life: some sensors remember results for
equal commands. With --compare also under Falco and Tracee, with the settings of test/attack_tools.py.
CPU time and memory are those of the sensor's container. Memory is what the program and its eBPF maps
use, without files that the kernel keeps in memory as long as there is room.
"""
import json, random, re, statistics, sys, time
import attack_tools as tools

STARTS, FILES, READS, IMAGE, BOX = 4000, 20000, 100000, "python:3.13-alpine", "mini-edr-bench"
LOAD = f"""
import os, time
t = time.perf_counter()
for i in range({STARTS}):
    os.waitpid(os.posix_spawn('/bin/true', ['true', str(i)], {{}}), 0)
a = (time.perf_counter() - t) / {STARTS}
t = time.perf_counter()
for i in range({FILES}):
    os.close(os.open(f'/srv/{{i % 100}}', os.O_WRONLY | os.O_CREAT))
b = (time.perf_counter() - t) / {FILES}
t = time.perf_counter()
for i in range({READS}):
    os.close(os.open(f'/srv/{{i % 100}}', os.O_RDONLY))
print(a * 1e6, b * 1e6, (time.perf_counter() - t) / {READS} * 1e6)"""


def load():
    return [float(x) for x in tools.docker("run", "--rm", "--network", "none", IMAGE, "python3", "-c", LOAD).split()]


def usage():
    """CPU seconds and MiB of the sensor's container so far, from its cgroup."""
    pid = tools.docker("inspect", "-f", "{{.State.Pid}}", BOX).strip()
    out = tools.docker("run", "--rm", "--network", "none", "--pid", "host", "--cgroupns", "host", "-v", "/sys/fs/cgroup:/cg:ro", IMAGE,
                       "sh", "-c", f"c=/cg$(sed -n 's/^0:://p' /proc/{pid}/cgroup); head -1 $c/cpu.stat; grep -E '^(anon|kernel) ' $c/memory.stat").split()
    return int(out[1]) / 1e6, (int(out[3]) + int(out[5])) / (1 << 20)


def mini(*flags):
    def start(name):
        tools.docker("run", "-d", "--name", name, "--network", "none", "--pid", "host", "--cap-drop", "ALL",
                     "--cap-add", "BPF", "--cap-add", "PERFMON", tools.sensor_image(), *flags)
        return '"ready"'
    return start


def lost(log):
    """The number of lost events, or None if the product does not say."""
    if m := re.search(r'^\{"type":"stats".*"lost":(\d+)', log.strip().splitlines()[-1]):
        return int(m[1])
    if "Syscall event drop monitoring" in log:  # Falco: how often it noticed that events were dropped
        return int(re.search(r"event drop detected: (\d+)", log)[1])


def with_sensor(start):
    try:
        ready = start(BOX)
        for _ in range(300):
            if not ready or ready in tools.docker("logs", BOX):
                break
            time.sleep(0.1)
        else:
            sys.exit("sensor did not start: " + tools.docker("logs", BOX))
        time.sleep(1 if '"ready"' == ready else 10)  # the others go on loading
        cpu, _ = usage()
        t = load()
        time.sleep(1)
        after, memory = usage()
        tools.docker("stop", BOX)
        return *t, after - cpu, memory, lost(tools.docker("logs", "--tail", "50", BOX))
    finally:
        tools.docker("rm", "-f", "-v", BOX, check=False)


def main():
    argv = [a for a in sys.argv[1:] if a != "--compare"]
    rounds = int(argv[0]) if argv else 6
    tools.docker("compose", "-f", str(tools.ROOT / "compose.yaml"), "build", timeout=900)
    sensors = {"mini-edr -alerts-only": mini("-alerts-only"), "mini-edr, all events": mini()}
    if "--compare" in sys.argv:
        sensors |= {tools.FALCO_DEFAULT: lambda name: tools.start_falco(name, extra=False), tools.FALCO_ALL: tools.start_falco, tools.TRACEE: tools.start_tracee}
    tools.docker("pull", "-q", IMAGE, timeout=600)
    load()  # warm up
    off, on = [], {k: [] for k in sensors}
    for _ in range(rounds):
        off.append(load())
        for k in random.sample(list(sensors), len(sensors)):
            on[k].append(with_sensor(sensors[k]))
    result = {"rounds": rounds, "without": [round(statistics.median(r[i] for r in off), 2) for i in range(3)]}
    for i, what in enumerate((f"program start ({STARTS})", f"file opened for writing ({FILES})", f"file opened for reading ({READS})")):
        base = statistics.median(r[i] for r in off)
        print(f"{what}, median of {rounds} rounds, us:")
        print(f"  {'without sensor':22}{base:8.2f}   ({' '.join(f'{r[i]:.2f}' for r in off)})")
        for name, rows in on.items():
            t = statistics.median(r[i] for r in rows)
            print(f"  {name:22}{t:8.2f}   {t - base:+.2f} ({(t - base) / base:+.0%})   ({' '.join(f'{r[i]:.2f}' for r in rows)})")
    for name, rows in on.items():
        cpu, memory = statistics.median(r[3] for r in rows), statistics.median(r[4] for r in rows)
        missing = None if rows[0][5] is None else sum(r[5] for r in rows)
        result[name] = {"us": [round(statistics.median(r[i] for r in rows), 2) for i in range(3)], "cpu_s": round(cpu, 2), "mib": round(memory), "lost": missing}
        print(f"{name:22} {cpu:5.2f} s CPU per round, {memory:4.0f} MiB, {'it is not known how many' if missing is None else missing} lost")
    tools.OUT.mkdir(exist_ok=True)
    (tools.OUT / "bench.json").write_text(json.dumps(result, indent=1), "utf-8")


if __name__ == "__main__":
    main()

"""Runs one test of Atomic Red Team in this container, or lists all that are for Linux.

atomic.py list | atomic.py GUID
"""
import glob, json, os, re, subprocess, sys, time
import yaml

ROOT = "/root/AtomicRedTeam/atomics"


def tests():
    for f in sorted(glob.glob(f"{ROOT}/T*/T*.yaml")):
        doc = yaml.safe_load(open(f, encoding="utf-8"))
        for t in doc["atomic_tests"]:
            if "linux" in t["supported_platforms"] and t["executor"]["name"] in ("sh", "bash"):
                yield doc["attack_technique"], doc["display_name"], t


def fill(text, t):
    for name, a in (t.get("input_arguments") or {}).items():
        text = text.replace("#{%s}" % name, str(a.get("default") if a.get("default") is not None else ""))
    return re.sub(r"\$?PathToAtomicsFolder", ROOT, text)


def shell(name, command):
    return subprocess.run([name, "-c", command], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode


if sys.argv[1] == "list":
    print(json.dumps([{"id": t["auto_generated_guid"], "technique": n, "technique_name": d, "name": t["name"]} for n, d, t in tests()]))
    sys.exit()
_, _, t = next(x for x in tests() if x[2]["auto_generated_guid"] == sys.argv[1])
name = t["executor"]["name"]
for d in t.get("dependencies") or []:
    check, get = fill(d["prereq_command"], t), fill(d.get("get_prereq_command") or "false", t)
    try:
        if shell(name, check) and (shell(name, get) or shell(name, check)):
            print("\nMISSING", d["description"].strip())
            sys.exit()
    except subprocess.TimeoutExpired:
        print("\nMISSING", d["description"].strip())
        sys.exit()
# The program name marks where the test itself begins in the output of the sensor.
os.environ["COMMAND"] = fill(t["executor"]["command"], t)
os.chdir("/tmp")
time.sleep(1)
os.execvp("apache2", ["apache2", "/service.py", name])

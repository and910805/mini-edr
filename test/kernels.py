#!/usr/bin/env python3
"""Runs mini-edr on the kernels of several Linux distributions, each in a small virtual machine.

Usage: python3 test/kernels.py [names] [--jobs N] [--log] [--fetch-only]
Needs only Docker and Python 3: QEMU runs in a container and emulates the CPU, so no KVM is needed and ARM64
works on x86-64 as well. The kernels are downloaded once (about 670 MB; 200 MB are kept in test/kernels/).
Without names, every kernel is tested, those of distributions that offer cgroup v1 in both modes.
Each virtual machine runs the attacks of test/cases.py in container-like cgroups, checks a service that
was running before the sensor, one outside any container with -host, and pausing, releasing and ending programs.
"""
import argparse, hashlib, json, shutil, subprocess, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STORE = ROOT / "test" / "kernels"
QEMU, PYTHON = "edr-kernel-test", "python:3.13-alpine"
DEBIAN, UBUNTU, PORTS, ROCKY = ("https://deb.debian.org/debian/pool/main/l/", "http://archive.ubuntu.com/ubuntu/pool/main/l/linux/",
                                "http://ports.ubuntu.com/ubuntu-ports/pool/main/l/linux/", "https://download.rockylinux.org/pub/rocky/")
# name, CPU, cgroup versions to test (the first is what the distribution uses), address, SHA-256.
# "H" is a hybrid of both, as systemd offers it.
# "A" instead of a cgroup version: version 2, and the sensor also gets CAP_SYS_ADMIN, which Debian asks for on ARM64 before Linux 6.4.
KERNELS = [
    ("rocky8", "x86_64", "12H", ROCKY + "8.10/BaseOS/x86_64/os/Packages/k/kernel-core-4.18.0-553.el8_10.x86_64.rpm", "b8c3e03882cc219c69392acd3badd8df5f0cef327f539f06ddebfe01d41a1fc6"),
    ("debian11", "x86_64", "21", DEBIAN + "linux-signed-amd64/linux-image-5.10.0-32-amd64_5.10.223-1_amd64.deb", "86a6792f3a03ab15a643f385830cdaa921f15e3e9c8bf63aa55a9243c62fc797"),
    ("rocky9", "x86_64", "21", ROCKY + "9.9/BaseOS/x86_64/os/Packages/k/kernel-core-5.14.0-741.37.1.el9_9.x86_64.rpm", "8dc2874dbbb5f7f38e5eba686b02e4f15982e61b7a8cb6f72c41c22fb1692a13"),
    ("ubuntu2204", "x86_64", "21H", UBUNTU + "linux-image-unsigned-5.15.0-217-generic_5.15.0-217.227_amd64.deb", "b4509756ff93abe7cbb7f0604e91bf5f145b8f0171e7b67980175a7f2a05c20a"),
    ("debian12", "x86_64", "2", DEBIAN + "linux-signed-amd64/linux-image-6.1.0-50-amd64_6.1.176-1_amd64.deb", "7b5597492a0a65aee61985a492e6bcc3f2cde830072a0e3b3d8c7e1b90279bd3"),
    ("opensuse156", "x86_64", "21", "https://download.opensuse.org/distribution/leap/15.6/repo/oss/x86_64/kernel-default-6.4.0-150600.20.1.x86_64.rpm", "d2c08eb733806a18290b931f24962bff4a4d887e621a0edebeede90e8e588a83"),
    ("ubuntu2404", "x86_64", "2", UBUNTU + "linux-image-unsigned-6.8.0-163-generic_6.8.0-163.163_amd64.deb", "cf56285ee7c762e73c8337fceaa7f11fc457aae4567ad65527e9bd83d6a3e791"),
    ("debian13", "x86_64", "2", DEBIAN + "linux-signed-amd64/linux-image-6.12.117+deb13-amd64_6.12.117-1_amd64.deb", "ca712d36790184f6ac125ce2b20ea4e2202ae6bb7817b7de268f1f0115ccda73"),
    ("debian11-arm64", "aarch64", "A", DEBIAN + "linux-signed-arm64/linux-image-5.10.0-32-arm64_5.10.223-1_arm64.deb", "53850b52e93158e3055c1d18a5527f9f95250f44b16ee48fb5ab0b42bed44665"),
    ("rocky9-arm64", "aarch64", "2", ROCKY + "9.9/BaseOS/aarch64/os/Packages/k/kernel-core-5.14.0-741.37.1.el9_9.aarch64.rpm", "f2d353787251756f493ce1b845736810229f9ff19fb3595d0db4fc48025d44b4"),
    ("ubuntu2204-arm64", "aarch64", "2", PORTS + "linux-image-unsigned-5.15.0-217-generic_5.15.0-217.227_arm64.deb", "5b2903a42916245d0be3372598c0b1257d80f1d2b75a6ffa5a953389fe736b77"),
    ("debian12-arm64", "aarch64", "A", DEBIAN + "linux-signed-arm64/linux-image-6.1.0-50-arm64_6.1.176-1_arm64.deb", "914f75b57a8e165d85fb910c3e2dcc7000a05a9fea3f42f90b26e8dd590d5f06"),
    ("debian13-arm64", "aarch64", "2", DEBIAN + "linux-signed-arm64/linux-image-6.12.117+deb13-arm64_6.12.117-1_arm64.deb", "73805585385c78e048e63fdfba66da36bab724c2cdebd96a3055a8a4f1ae287a"),
]
PLATFORM = {"x86_64": "linux/amd64", "aarch64": "linux/arm64"}
MACHINE = {"x86_64": ["qemu-system-x86_64", "-cpu", "max"], "aarch64": ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a76"]}
CONSOLE = {"x86_64": "ttyS0", "aarch64": "ttyAMA0"}


def docker(*args, timeout=900, **kw):
    r = subprocess.run(["docker", *map(str, args)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, **kw)
    if r.returncode:
        sys.exit(f"docker {' '.join(map(str, args))[:300]}\n{r.stdout[-3000:]}{r.stderr[-3000:]}")
    return r.stdout.strip()


def addresses(url):
    """The distributions remove old packages. These places keep them; the SHA-256 is checked anyway."""
    return [url, url.replace("https://deb.debian.org/debian/", "https://snapshot.debian.org/archive/debian/20261220T000000Z/")
            .replace(ROCKY, "https://dl.rockylinux.org/vault/rocky/")
            .replace(UBUNTU, "https://launchpad.net/ubuntu/+archive/primary/+files/").replace(PORTS, "https://launchpad.net/ubuntu/+archive/primary/+files/")]


def kernel_file(kernel):
    return STORE / f"{kernel[0]}-{kernel[4][:8]}.vmlinuz"


def fetch(kernel):
    """Downloads a kernel package, checks it, and keeps only the kernel. Returns what went wrong, if anything."""
    name, _, _, url, digest = kernel
    image = kernel_file(kernel)
    if image.exists():
        return None
    package = STORE / "pkg" / f"{name}.{url[-3:]}"  # a short name, because Windows limits the length of paths
    package.parent.mkdir(exist_ok=True)
    problem = None
    for address in addresses(url):
        try:
            with urllib.request.urlopen(urllib.request.Request(address, headers={"User-Agent": "generic-client"}), timeout=120) as r, open(package, "wb") as f:
                shutil.copyfileobj(r, f)
        except OSError as e:
            problem = f"{address}: {e}"
            continue
        got = hashlib.sha256(package.read_bytes()).hexdigest()
        problem = None if got == digest else f"{address}: unexpected SHA-256 {got}"
        if not problem:
            break
    if problem:
        package.unlink(missing_ok=True)
        return problem
    # The package is data: only the kernel is taken out, in a container without network.
    script = """set -e; cd /tmp; bsdtar -xf "/pkg/$1"; for d in data.tar*; do [ ! -e "$d" ] || bsdtar -xf "$d"; done
f=$(find . -type f \\( -name 'vmlinuz*' -o -name 'Image*' \\) ! -name '*.hmac' | head -1); install -m 644 "$f" "/store/$2" """
    docker("run", "--rm", "--network", "none", "-v", f"{package.parent}:/pkg:ro", "-v", f"{STORE}:/store", QEMU, "sh", "-c", script, "sh", package.name, image.name)
    package.unlink()
    return None


def build(arch):
    """The disk of the virtual machine: Alpine with Python, the sensor and the test."""
    out = STORE / "build" / arch
    out.mkdir(parents=True, exist_ok=True)
    image, python = f"edr-vm-{arch}", f"edr-python-{arch}"
    docker("build", "-q", "--platform", PLATFORM[arch], "--target", "release", "-t", image, ROOT)
    # A name for each platform: without the containerd image store, Docker keeps an image for one platform only.
    docker("build", "-q", "--platform", PLATFORM[arch], "-t", python, "-", input=f"FROM {PYTHON}\n")
    for source, command in ((image, ["cp", ":/mini-edr", out / "mini-edr"]), (python, ["export", "-o", out / "rootfs.tar", ""])):
        name = f"edr-files-{arch}"
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        docker("create", "--platform", PLATFORM[arch], "--name", name, source, "/none")
        docker(*[name + x if x in ("", ":/mini-edr") else x for x in command])
        docker("rm", name)
    script = """set -e; mkdir /r; cd /r; bsdtar -xf /out/rootfs.tar; rm -rf usr/local/lib/python3*/test usr/local/lib/python3*/ensurepip usr/local/lib/python3*/idlelib
mkdir -p vm/intel; cp /out/mini-edr /test/cases.py /test/vm/run.py vm/; cp /test/intel/* vm/intel/; tr -d '\\r' < /test/vm/init > init; chmod 755 init vm/mini-edr
find . | cpio -o -H newc 2>/dev/null | gzip -1 > /out/initrd"""
    docker("run", "--rm", "--network", "none", "-v", f"{out}:/out", "-v", f"{ROOT / 'test'}:/test:ro", QEMU, "sh", "-c", script)
    (out / "rootfs.tar").unlink()


def boot(job):
    kernel, cgroup, log = job
    name, arch = kernel[:2]
    args = f"console={CONSOLE[arch]} quiet panic=-1 rdinit=/init edr_cgroup={cgroup.replace('A', '2')}" + (" edr_admin=1" if cgroup == "A" else "") + (" edr_log=1" if log else "")
    started = time.time()
    cmd = ["docker", "run", "--rm", "--network", "none", "-v", f"{STORE}:/store:ro", QEMU, *MACHINE[arch], "-accel", "tcg,thread=multi", "-smp", "2", "-m", "1536",
           "-nographic", "-no-reboot", "-net", "none", "-kernel", f"/store/{kernel_file(kernel).name}", "-initrd", f"/store/build/{arch}/initrd", "-append", args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        text = r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        text = (e.stdout or b"").decode("utf-8", "replace") + "\ntimeout"
    (STORE / "log").mkdir(exist_ok=True)
    (STORE / "log" / f"{name}-v{cgroup}.txt").write_text(text, encoding="utf-8")
    line = next((x for x in text.splitlines() if "RESULT {" in x), None)  # the BIOS can leave its own characters in front
    result = json.loads(line[line.index("RESULT {") + 7:]) if line else {"started": False, "errors": text[-1500:]}
    return name, cgroup, result, time.time() - started


def good(r):
    return bool(r.get("started") and r["early"] and r["early_args"] and r["host"] and not r["relative"] and all(c["ok"] for c in r["cases"].values()) and all(r["pause"].values()) and r["stats"]["lost"] == 0)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("names", nargs="*")
    a.add_argument("--jobs", type=int, default=5, help="virtual machines at the same time, each with 2 CPUs and 1.5 GB")
    a.add_argument("--log", action="store_true", help="keep every event in test/kernels/log/")
    a.add_argument("--fetch-only", action="store_true")
    a = a.parse_args()
    kernels = [k for k in KERNELS if not a.names or k[0] in a.names]
    if not kernels:
        sys.exit("known names: " + " ".join(k[0] for k in KERNELS))
    STORE.mkdir(exist_ok=True)
    docker("build", "-q", "-t", QEMU, ROOT / "test" / "vm")
    with ThreadPoolExecutor(6) as ex:
        missing = {k[0]: problem for k, problem in zip(kernels, ex.map(fetch, kernels)) if problem}
        kernels = [k for k in kernels if k[0] not in missing]
        if a.fetch_only:
            print("\n".join(missing.values()) or "all kernels are here")
            return 1 if missing else 0
        list(ex.map(build, sorted({k[1] for k in kernels})))
    ok = not missing
    for k, problem in missing.items():
        print(f"{k:18}NOT TESTED, no kernel: {problem}")
    with ThreadPoolExecutor(a.jobs) as ex:
        for name, cgroup, r, seconds in ex.map(boot, [(k, v, a.log) for k in kernels for v in k[2]]):
            fine = good(r)
            ok &= fine
            cases = r.get("cases", {})
            print(f"{name:18}{r.get('kernel', '?'):40}cgroup {dict(A='v2 +ADMIN', H='hybrid').get(cgroup, 'v' + cgroup):10}{'kprobe' if r.get('kprobes') else 'fentry'}  {'ok' if fine else 'FAILED'}  {sum(c.get('ok', False) for c in cases.values())}/{len(cases)} cases  {seconds:.0f} s", flush=True)
            if fine:
                continue
            if not r.get("started"):
                print("    " + r.get("errors", "").strip()[-1200:].replace("\n", "\n    "))
                continue
            for case, c in cases.items():
                if not c["ok"]:
                    print(f"    {case}: worked {c['worked']}, missing {sorted(set(c['want']) - set(c['got']))} {c['out'].strip()[-200:]}")
            print(f"    early {r['early_seen']} {r['early']} {r['early_args']}, host {r['host']}, pause {r['pause']}, relative {r['relative']}, lost {r['stats']['lost']}, {r['errors'].strip()[-600:]}")
    print("[PASS]" if ok else "[FAIL]")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

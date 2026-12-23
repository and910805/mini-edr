#!/usr/bin/env python3
"""Test of update.sh with real containers: updates, refused origins, conflicts and versions that do not start.

Usage: python3 test/update.py    (on Linux or WSL, about two minutes)
The script itself runs, with other addresses in it. A small server takes the place of GitHub and of the registry; the
registry is in a container, because Docker may run in another network than this test. An image that only looks at its
arguments takes the place of cosign. What cosign says about real signatures is tested when a version is released
(.github/workflows/release.yml).
"""
import concurrent.futures, functools, http.server, json, os, re, shutil, signal, subprocess, sys, tarfile, tempfile, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = "edr-test-server"
failed = []

# In place of cosign: accepts what is in /good, a list of image@digest, identity and commit.
COSIGN = """FROM python:3.13-alpine
COPY good /good
ENTRYPOINT ["python3", "-c", "import sys; a = sys.argv[1:]; g = lambda n: a[a.index(n) + 1]; \\
 line = ' '.join([a[-1], g('--certificate-identity'), g('--certificate-github-workflow-sha')]); \\
 sys.exit(0 if a[0] == 'verify-attestation' and g('--type') == 'slsaprovenance1' and 'token.actions.githubusercontent.com' in g('--certificate-oidc-issuer') and line in open('/good').read().split(chr(10)) else 'no matching attestations')"]
"""


def run(*args, cwd=None, check=True, **more):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=90, **more)
    if check and r.returncode:
        sys.exit(f"{' '.join(map(str, args))[:300]}\n{r.stdout}{r.stderr}")
    return r


docker = lambda *a, **k: run("docker", *a, **k).stdout.strip()


began = time.time()


def check(name, ok, seen=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {time.time() - began:4.0f} s  {name}" + ("" if ok else f": {seen}"), flush=True)
    if not ok:
        failed.append(name)


class Server(http.server.BaseHTTPRequestHandler):
    """GitHub (a repository as files, and the redirect to the newest release) and a registry in one."""
    root = Path("/srv")

    def do_GET(self):
        path = self.path.split("?")[0]
        tags = json.loads((self.root / "tags.json").read_text())
        if path == "/repo.git/releases/latest":
            self.send_response(302)
            self.send_header("Location", f"http://{self.headers['Host']}/repo.git/releases/tag/v{list(tags)[-1]}")
            self.end_headers()
            return
        data, kind = None, "application/octet-stream"
        if path == "/v2/":
            data = b"{}"
        elif m := re.fullmatch(r"/v2/mini-edr/(manifests|blobs)/(.+)", path):
            f = self.root / "blobs" / tags.get(m[2], m[2]).removeprefix("sha256:")
            if f.is_file():
                data = f.read_bytes()
                if m[1] == "manifests":
                    kind = json.loads(data)["mediaType"]
                self.digest = "sha256:" + f.name
        elif path.startswith("/repo.git/") and (f := self.root / path[1:]).is_file():
            data = f.read_bytes()
        self.send_response(200 if data is not None else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data or b"")))
        if getattr(self, "digest", None):
            self.send_header("Docker-Content-Digest", self.digest)
        self.end_headers()
        if self.command == "GET" and data:
            self.wfile.write(data)

    do_HEAD = do_GET

    def log_message(self, *a):
        pass


def main(tmp):
    git = functools.partial(run, "git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main", "-c", "advice.detachedHead=false")
    tags, blobs, public = {}, tmp / "public" / "blobs", tmp / "public"
    blobs.mkdir(parents=True)
    docker("run", "-d", "--name", SERVER, "--network", "host", "-v", f"{public}:/srv:ro", "-v", f"{Path(__file__).resolve()}:/update.py:ro", "python:3.13-alpine", "python3", "/update.py", "--serve")
    Server.root = public
    here = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=here.serve_forever, daemon=True).start()
    source = f"http://127.0.0.1:{here.server_port}/repo.git"
    while not (port := docker("logs", SERVER)):
        time.sleep(0.1)
    at = f"127.0.0.1:{port}"

    # Releases: a commit with a tag, an image, and the proof that they belong together.
    work, bare, home = tmp / "work", public / "repo.git", tmp / "home of the sensor"
    work.mkdir()
    for f in ("compose.yaml", "compose.respond.yaml", ".gitignore"):
        shutil.copy(ROOT / f, work)
    (work / "intel").mkdir()
    (work / "intel" / "README").write_text("x")
    script = (ROOT / "update.sh").read_text("utf-8")
    for a, b in ((r"^source=.*$", f"source={source}"), (r"^image=.*$", f"image={at}/mini-edr"), (r"^cosign=.*$", "cosign=edr-test-cosign"), ("=https'", "=http'")):
        script, n = re.subn(a, b, script, flags=re.M)
        assert n == 1, a
    (work / "update.sh").write_text(script, "utf-8", newline="\n")
    (work / "update.sh").chmod(0o755)
    git("init", "-q", cwd=work)
    good, commits = [], {}

    # Only these are ever started; the images of the others are small.
    pool = concurrent.futures.ThreadPoolExecutor()
    real = {v: pool.submit(run, "docker", "build", "-q", "--provenance=false", "--build-arg", f"VERSION={v}", "-t", f"edr-test-{'own' if v == '0.9.1' else 'release'}:{v}", str(ROOT)) for v in ("0.9.1", "0.9.4", "0.9.7")}

    def release(version, dockerfile="FROM scratch\nWORKDIR /x\n", change=None, proof=True):
        if change:
            change(work)
        (work / "VERSION").write_text(version)
        git("add", "-A", cwd=work)
        git("commit", "-q", "-m", version, cwd=work)
        git("tag", "-a", "v" + version, "-m", version, cwd=work)
        commits[version] = git("rev-parse", "HEAD", cwd=work).stdout.strip()
        name = f"edr-test-release:{version}"
        if version in real and version != "0.9.1":  # that one is an own build
            real[version].result()
        else:
            run("docker", "build", "-q", "--provenance=false", "-t", name, "-", input=dockerfile + f"LABEL version={version}\n")
        run("docker", "save", "-o", str(tmp / "image.tar"), name)
        docker("rmi", name)
        with tarfile.open(tmp / "image.tar") as t:
            index = json.load(t.extractfile("index.json"))
            for m in t.getmembers():
                if m.isfile() and m.name.startswith("blobs/sha256/"):
                    (blobs / m.name.rsplit("/", 1)[1]).write_bytes(t.extractfile(m).read())
        digest = tags[version] = index["manifests"][0]["digest"]
        if proof:
            good.append(f"{at}/mini-edr@{digest} https://github.com/and910805/mini-edr/.github/workflows/release.yml@refs/tags/v{version} {commits[version]}")
        (tmp / "cosign").mkdir(exist_ok=True)
        (tmp / "cosign" / "good").write_text("\n".join(good))
        run("docker", "build", "-q", "-t", "edr-test-cosign", "-f", "-", str(tmp / "cosign"), input=COSIGN)
        shutil.rmtree(bare, ignore_errors=True)
        git("clone", "-q", "--bare", str(work), str(bare))
        git("update-server-info", cwd=bare)
        (public / "tags.json").write_text(json.dumps(tags))

    def replace(file, a, b):
        def change(folder):
            f = folder / file
            assert a in f.read_text("utf-8")
            f.write_text(f.read_text("utf-8").replace(a, b), "utf-8", newline="\n")
        return change

    env = {k: v for k, v in os.environ.items() if not k.startswith(("MINI_EDR_", "COMPOSE_"))} | {"LC_ALL": "C.UTF-8"}
    update = lambda *a, **k: run("./update.sh", *a, cwd=home, check=False, env={**env, **k})
    files = ("-f", "compose.yaml", "-f", "compose.respond.yaml")
    ids = lambda: docker("inspect", "-f", "{{.Id}} {{.State.Status}} {{.RestartCount}}", "mini-edr", "mini-edr-console")
    version = lambda: docker("exec", "mini-edr", "/mini-edr", "-version").split()[1]
    state = lambda: (ids(), git("rev-parse", "HEAD", cwd=home).stdout, git("diff", cwd=home).stdout, (home / ".env").read_bytes(), (home / ".env").is_symlink(), (home / "VERSION").read_text(), git("status", "--short", cwd=home).stdout)

    def unchanged(name, before, r, code, text):
        left = (home / ".git" / "mini-edr-update").exists()
        check(name, r.returncode == code and text in r.stdout + r.stderr and state() == before and not left, (r.returncode, r.stdout, r.stderr, left, [a == b for a, b in zip(state(), before)]))

    print("The first version is built here, and its owner has changed it")
    release("0.9.0")
    git("clone", "-q", source, str(home))
    r = update(COMPOSE_FILE="/not/here.yaml")  # for something else in this shell
    check("the first installation fails: nothing is left", r.returncode == 1 and "nothing is running" in r.stderr and not docker("ps", "-aq", "--filter", "name=^mini-edr") and not (home / ".env").exists()
          and git("symbolic-ref", "--short", "HEAD", cwd=home).stdout == "main\n" and not (home / ".git" / "mini-edr-update").exists(), (r.stdout, r.stderr))
    replace("compose.yaml", "command: [-alerts-only]", "command: [-alerts-only, -services=myapp]")(home)
    replace("compose.respond.yaml", "-hold=program]", "]")(home)  # other containers may run here
    replace("compose.respond.yaml", "8470:8470", "18470:8470")(home)
    replace("compose.respond.yaml", "\nvolumes:\n  state:", "  once: { image: python:3.13-alpine, command: ['true'], network_mode: none }\n\nvolumes:\n  state:")(home)  # ends by itself
    r = update("--check")
    check("without a sensor it says so", r.returncode == 1 and "not running" in r.stderr, r.stderr)
    real["0.9.1"].result()
    # A link, a line that is not UTF-8, and no end of the last line.
    kept = "MINI_EDR_LANG=zh # ".encode() + "\u4e2d\u6587".encode("big5")
    (tmp / "settings").write_bytes(kept + b"\nMINI_EDR_IMAGE=edr-test-own:0.9.1")
    (tmp / "settings").chmod(0o600)
    (home / ".env").symlink_to(tmp / "settings")
    run("docker", "compose", "run", "mini-edr", "-version", cwd=home, env=env)  # leaves a container that has ended
    run("docker", "compose", *files, "up", "-d", "--no-build", cwd=home, env=env)
    time.sleep(2)
    before = state()
    unchanged("nothing newer", before, update(), 0, "0.9.1 is up to date")

    print("Refused")
    release("0.9.1", proof=False)
    unchanged("the same version", before, update(), 0, "0.9.1 is up to date")
    release("0.9.2", proof=False)
    unchanged("--check only tells", before, update("--check"), 10, "0.9.2 is available, this is 0.9.1")
    unchanged("an image without proof", before, update(), 1, "NOT INSTALLED")
    unchanged("--check with a version", before, update("--check", "0.9.2"), 1, "takes no version")
    unchanged("--verify says the same", before, update("--verify", "0.9.2"), 1, "NOT INSTALLED")
    good.append(f"{at}/mini-edr@{tags['0.9.2']} https://github.com/and910805/mini-edr/.github/workflows/release.yml@refs/tags/v0.9.2 {commits['0.9.1']}")
    release("0.9.3", proof=False)
    unchanged("files from another commit than the image", before, update("0.9.2"), 1, "NOT INSTALLED")
    unchanged("no such version", before, update("7.7.7"), 1, "was not found")
    unchanged("not a version", before, update("1.0;id"), 1, "is not a version")
    git("commit", "-q", "--allow-empty", "-m", "own", cwd=home)
    git("update-ref", "refs/remotes/origin/own", "HEAD", cwd=home)  # as after a push to a fork
    unchanged("own commits", state(), update(), 1, "commits of its own")
    git("reset", "-q", "--soft", "HEAD~1", cwd=home)
    git("add", "compose.yaml", cwd=home)
    unchanged("staged changes", state(), update(), 1, "git reset")
    git("reset", "-q", cwd=home)
    git("update-index", "--assume-unchanged", "compose.yaml", cwd=home)
    unchanged("changes that git does not see", state(), update(), 1, "--no-assume-unchanged")
    git("update-index", "--no-assume-unchanged", "compose.yaml", cwd=home)
    (home / "sigma").mkdir()
    (home / "sigma" / "own.yml").write_text("x")
    unchanged("own rules, which the image does not have", state(), update(), 1, "sigma/")
    shutil.rmtree(home / "sigma")
    inner = tmp / "outer" / "mini-edr"
    shutil.copytree(work, inner, ignore=shutil.ignore_patterns(".git"))
    git("init", "-q", cwd=inner.parent)
    git("add", "-A", cwd=inner.parent)
    git("commit", "-q", "-m", "x", cwd=inner.parent)
    r = run("./update.sh", cwd=inner, check=False, env=env)
    check("inside another repository", r.returncode == 1 and "part of another git repository" in r.stderr, r.stderr)
    check("(as before)", state() == before)

    print("Installed")
    release("0.9.4", change=replace("compose.yaml", "driver: json-file", "driver: json-file # new"))
    start = time.time()
    (tmp / "other.env").write_text("MINI_EDR_IMAGE=mini-edr\n")
    r = update(COMPOSE_ENV_FILES=str(tmp / "other.env"), MINI_EDR_IMAGE="mini-edr")
    text = (home / "compose.yaml").read_text("utf-8")
    check("the new version runs", r.returncode == 0 and "mini-edr 0.9.4 is running (before: 0.9.1)" in r.stdout and version() == "0.9.4", (r.stdout, r.stderr))
    check("with the new files and the own changes", "# new" in text and "-services=myapp" in text and (home / "VERSION").read_text() == "0.9.4", text)
    check("both containers have the image that was checked", set(docker("inspect", "-f", "{{.Config.Image}}", "mini-edr", "mini-edr-console").split()) == {f"{at}/mini-edr@{tags['0.9.4']}"})
    check(".env keeps its other lines, its rights and the link", (tmp / "settings").read_bytes() == kept + f"\nMINI_EDR_IMAGE={at}/mini-edr@{tags['0.9.4']}\n".encode() and (home / ".env").is_symlink()
          and (home / ".env").stat().st_mode & 0o777 == 0o600, (home / ".env").read_bytes())
    stopped, ready = docker("inspect", "-f", "{{.Created}}", "mini-edr"), next(json.loads(l)["time"] for l in docker("logs", "mini-edr").splitlines() if '"type":"ready"' in l)
    print(f"       the update took {time.time() - start:.0f} s; from the new container ({stopped[11:23]}) until it watches ({ready[11:23]})")
    before = state()
    unchanged("nothing newer", before, update(), 0, "0.9.4 is up to date")
    unchanged("the documented command still works", before, run("docker", "compose", *files, "up", "-d", cwd=home, env=env, check=False), 0, "")

    print("Put back")
    release("0.9.5", dockerfile=f"FROM {at}/mini-edr@{tags['0.9.4']}\nENTRYPOINT [\"/mini-edr\", \"-no-such-option\"]\n")
    line = f"MINI_EDR_IMAGE={at}/mini-edr@{tags['0.9.4']}\n".encode()
    (tmp / "settings").write_bytes((tmp / "settings").read_bytes().replace(line, b""))  # as if it came from the environment
    before = state()
    r = update()
    after = state()
    check("a version that does not start", r.returncode == 1 and "0.9.5 does not run" in r.stderr and "version 0.9.4 is running" in r.stderr and version() == "0.9.4" and after[1:] == before[1:] and "restarting" not in after[0], (r.stdout, r.stderr, after))
    (tmp / "settings").write_bytes((tmp / "settings").read_bytes() + line)
    before = state()
    release("0.9.6", change=replace("compose.yaml", "command: [-alerts-only]", "command: [-alerts-only, -other]"))
    unchanged("a change that does not fit", before, update(), 1, "your changes to compose.yaml do not fit")
    release("0.9.7", change=lambda f: [replace("compose.yaml", "command: [-alerts-only, -other]", "command: [-alerts-only]")(f), (f / "mine.txt").write_text("theirs")])
    (home / "mine.txt").write_text("mine")
    unchanged("a file that would be overwritten", state(), update(), 1, "0.9.4 is running")
    check("(it is still there)", (home / "mine.txt").read_text() == "mine")
    (home / "mine.txt").unlink()
    hook = "http://127.0.0.1:9/x?a=1&b=$$2"
    run("docker", "compose", *files, "up", "-d", "--no-build", cwd=home, env={**env, "MINI_EDR_WEBHOOK": hook.replace("$$", "$"), "MINI_EDR_UPDATE_CHECK": "false"})
    before, r = state(), update()
    unchanged("settings that would be lost", before, r, 1, "would lose them")
    check("(both are named)", {"MINI_EDR_UPDATE_CHECK", "MINI_EDR_WEBHOOK"} == set(re.findall(r"MINI_EDR_\w+", r.stderr)), r.stderr)  # Docker gives them in any order
    with open(tmp / "settings", "a") as f:
        f.write(f"MINI_EDR_WEBHOOK='{hook.replace('$$', '$')}'\nMINI_EDR_UPDATE_CHECK=false\n")
    # Ctrl-C reaches all programs of the terminal, here also compose and tee, while the containers are replaced.
    p = subprocess.Popen(["sh", "-c", "./update.sh 2>&1 | tee ../said"], cwd=home, env=env, stdout=subprocess.DEVNULL, start_new_session=True)
    progress = home / ".git" / "mini-edr-update" / "compose"
    while p.poll() is None and not (progress.exists() and "Recreate" in progress.read_text()):
        time.sleep(0.01)
    os.killpg(p.pid, signal.SIGINT)
    p.wait(timeout=60)
    end = time.time() + 60  # the script goes on without its terminal
    while (home / ".git" / "mini-edr-update").exists() and time.time() < end:
        time.sleep(0.2)
    check("interrupted", not (home / ".git" / "mini-edr-update").exists() and version() == "0.9.4" and (home / "VERSION").read_text() == "0.9.4" and "running 0" in ids(), (tmp / "said").read_text())
    two = [pool.submit(update) for _ in range(2)]
    r, other = sorted((x.result() for x in two), key=lambda x: x.returncode)
    check("and tried again, twice at the same time", r.returncode == 0 and other.returncode == 1 and "another update" in other.stderr and version() == "0.9.7", (r.stdout, r.stderr, other.stdout, other.stderr))
    r = update("0.9.4")
    check("back to an older one, when asked for", r.returncode == 0 and version() == "0.9.4", (r.stdout, r.stderr))
    run("docker", "compose", *files, "down", "-v", cwd=home, env=env)
    fresh = tmp / "fresh"
    git("clone", "-q", "--depth", "1", f"file://{bare}", str(fresh))
    r = run("./update.sh", cwd=fresh, check=False, env=env)
    check("the first installation", r.returncode == 0 and "mini-edr 0.9.7 is running (before: none)" in r.stdout and version() == "0.9.7", (r.stdout, r.stderr))


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve"]:
        registry = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        print(registry.server_port, flush=True)
        registry.serve_forever()
    if os.name != "posix":
        sys.exit("this test needs Linux (or WSL)")
    if docker("ps", "-aq", "--filter", "name=^mini-edr(-console)?$"):
        sys.exit("a container mini-edr exists already; this test would replace it")
    folder = Path(tempfile.mkdtemp(prefix="edr-update-"))
    try:
        main(folder)
    finally:
        for home in ("home of the sensor", "fresh"):
            if (folder / home / "compose.yaml").exists():
                run("docker", "compose", "-f", "compose.yaml", "-f", "compose.respond.yaml", "down", "-v", "--remove-orphans", cwd=folder / home, check=False)
                left = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project.working_dir={folder / home}").split()
                run("docker", "rm", "-f", *left) if left else None
        run("docker", "rm", "-f", SERVER, check=False)
        images = [l.split()[1] for l in docker("images", "--no-trunc", "--format", "{{.Repository}} {{.ID}}").splitlines() if re.match(r"127\.0\.0\.1:\d+/mini-edr |edr-test-(release|cosign|own) ", l)]
        run("docker", "rmi", "-f", *sorted(set(images)), check=False) if images else None
        shutil.rmtree(folder, ignore_errors=True)
    print("[FAIL] " + ", ".join(failed) if failed else "[PASS]")
    sys.exit(1 if failed else 0)

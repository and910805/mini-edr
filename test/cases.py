"""Attacks written in Python, shared by the tests in containers (e2e.py) and in virtual machines (kernels.py).
Each prints EXPLOITED if it worked, independently of what the sensor reports."""
import os, shutil

MEMFD = """import os
fd = os.memfd_create('x', 0)
os.write(fd, open('/bin/busybox', 'rb').read())
os.execve(f'/proc/self/fd/{fd}', ['echo', 'EXPLOITED'], {})"""
# The same without a name for the kernel to report, and with one of 300 characters.
FEXECVE = """import os, subprocess
subprocess.run(['/bin/' + './' * 130 + 'sh', '-c', 'id; true'])
if os.fork() == 0:
    os.execve(os.open('/bin/busybox', os.O_RDONLY), ['sh', '-c', 'whoami; true'], {})
os.wait(); print('EXPLOITED')"""
SWAP = """import ctypes, os
os.makedirs('/etc/cron.d'); open('/etc/cron.d/x', 'w').close(); os.unlink('/etc/cron.d/x')
exec("import subprocess; subprocess.run(['touch', '/etc/cron.d/y'])")
open('/srv/evil', 'w').write('x')
assert ctypes.CDLL(None).syscall(316 if os.uname().machine == 'x86_64' else 276, -100, b'/etc/cron.d/y', -100, b'/srv/evil', 2) == 0  # renameat2, RENAME_EXCHANGE
print('EXPLOITED' if open('/etc/cron.d/y').read() == 'x' else '')"""
MEMORY = """import subprocess
p = subprocess.Popen(['sleep', '9']); open(f'/proc/{p.pid}/mem', 'rb').close(); p.kill(); print('EXPLOITED')"""
CHROOT = """import os
if os.fork() == 0:
    os.chroot('/etc'); open('/passwd', 'a').close(); open('/shadow').read(); os._exit(0)
os.wait(); print('EXPLOITED')"""
FASTOPEN = """import socket
try: socket.socket().sendto(b'x', socket.MSG_FASTOPEN, ('198.51.100.7', 443))
except OSError: print('EXPLOITED')"""
SETUID = "import os; os.umask(0); os.open('/srv/s', os.O_CREAT | os.O_WRONLY, 0o4755); print('EXPLOITED' if os.stat('/srv/s').st_mode & 0o4000 else '')"
LINKS = """import os
os.makedirs('/root/.ssh'); open('/srv/x', 'w').write('key'); os.symlink('/srv/x', '/root/.ssh/authorized_keys')
os.symlink('/tmp' + '/' * 1100 + '../etc/shadow', '/srv/y'); print('EXPLOITED' if open('/srv/y').read() else '')"""
LONG = """import os
os.chdir('/srv')
for _ in range(5): os.mkdir('d' * 200); os.chdir('d' * 200)
open('x.php', 'w').close(); print('EXPLOITED')"""
INTERPRETER = """import os, subprocess
open('/srv/a', 'w').write('#!/proc/self/root/bin/sh\\necho EXPLOITED'); os.chmod('/srv/a', 0o755); subprocess.run(['./a'], cwd='/srv')"""
# Programs behind names that a service made up, and code that names a package manager.
RENAMED = """import os, subprocess
%s; r = subprocess.run(['sh', '-c', 'id; true'], executable='/srv/x', capture_output=True)
print('EXPLOITED' if b'uid=' in r.stdout else '')"""
SYMLINK, HARDLINK, MOVED = RENAMED % "os.symlink('/bin/sh', '/srv/x')", RENAMED % "os.link('/bin/busybox', '/srv/x')", \
    RENAMED % "os.link('/bin/busybox', '/srv/y'); os.rename('/srv/y', '/srv/z'); os.symlink('z', '/srv/x')"
LOADER = """import glob, os, subprocess
os.symlink('/bin/busybox', '/srv/x')
r = subprocess.run([glob.glob('/lib/ld-musl-*')[0], '--argv0', 'sh', '/srv/x', '-c', 'id; true'], capture_output=True)
print('EXPLOITED' if b'uid=' in r.stdout else '')"""
INSTALLER = """import os, subprocess
subprocess.run(['python3', '-c', "open('/srv/x.php', 'w') #/npm", 'i']); print('EXPLOITED' if os.path.exists('/srv/x.php') else '')"""
SNIFF = "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 3); print('EXPLOITED')"

DONE = "; print('EXPLOITED')"
CONNECT = "import socket\ntry: socket.create_connection((%r, %d), 1)\nexcept OSError: print('EXPLOITED')"
# name, program, expected own rules
CASES = [
    ("command", "import os; os.system('id; true')" + DONE, {"EDR-001 low", "EDR-003 high"}),
    ("program without a file", MEMFD, {"EDR-015 high"}),
    ("programs with unusual names", FEXECVE, {"EDR-001 low", "EDR-003 high"}),
    ("two files change places", SWAP, {"EDR-004 high"}),
    ("files after chroot()", CHROOT, {"EDR-004 high", "EDR-012 high"}),
    ("connect with TCP Fast Open", FASTOPEN, {"EDR-009 high"}),
    ("connect to a listed address", CONNECT % ("198.51.100.7", 443), {"EDR-009 high"}),
    ("metadata service as IPv6", CONNECT % ("64:ff9b::a9fe:a9fe", 80), {"EDR-014 high"}),
    ("setuid program without chmod()", SETUID, {"EDR-018 high"}),
    ("setuid program", "import os; open('/srv/s', 'w').close(); os.chmod('/srv/s', 0o4755)" + DONE, {"EDR-018 high"}),
    ("symbolic links", LINKS, {"EDR-004 high", "EDR-029 medium"}),
    ("path of 1,000 characters", LONG, {"EDR-005 medium"}),
    ("script with an unusual interpreter", INTERPRETER, {"EDR-001 low", "EDR-006 high"}),
    ("shell behind a symbolic link", SYMLINK, {"EDR-001 low", "EDR-006 medium", "EDR-003 high"}),
    ("shell behind a hard link", HARDLINK, {"EDR-001 low", "EDR-006 medium", "EDR-003 high"}),
    ("shell behind a renamed hard link", MOVED, {"EDR-001 low", "EDR-006 medium", "EDR-003 high"}),
    ("shell behind a link, by the loader", LOADER, {"EDR-001 low", "EDR-006 medium", "EDR-003 high"}),
    ("code that names a package manager", INSTALLER, {"EDR-005 medium"}),
    ("memory of another process", MEMORY, {"EDR-019 high"}),
    ("record network traffic", SNIFF, {"EDR-020 medium"}),
    ("rename to a program file", "import os; open('/srv/a.tmp', 'w').close(); os.rename('/srv/a.tmp', '/srv/a.php')" + DONE, {"EDR-005 medium"}),
    ("hard link to a program file", "import os; open('/srv/b.tmp', 'w').close(); os.link('/srv/b.tmp', '/srv/b.php')" + DONE, {"EDR-005 medium"}),
    ("read the password file", "open('/etc/shadow').read()" + DONE, {"EDR-012 high"}),
    ("read the environment of PID 1", "import os; os.read(os.open('/proc/1/environ', os.O_RDWR | os.O_CREAT), 9)" + DONE, {"EDR-012 medium"}),
    ("crash", "import subprocess; subprocess.run(['sh', '-c', 'kill -SEGV $$'])" + DONE, {"EDR-011 medium"}),
    ("delete the command history", "import os; open('/root/.ash_history', 'w').close(); os.unlink('/root/.ash_history')" + DONE, {"EDR-017 high"}),
    ("empty the command history", "open('/root/.ash_history', 'w').write('x'); open('/root/.ash_history', 'w').close()" + DONE, {"EDR-017 high"}),
    ("shorten a log of the system", "import os; f = open('/var/log/auth.log', 'a'); f.write('x'); f.flush(); f.truncate(0)" + DONE, {"EDR-017 high"}),
    ("shorten a log by its name", "import os; open('/var/log/auth.log', 'w').write('x'); os.truncate('/var/log/auth.log', 0)" + DONE, {"EDR-017 high"}),
    ("kernel setting for core dumps", "open('/proc/sys/kernel/core_pattern', 'a').close()" + DONE, {"EDR-016 high"}),
]


def clean():
    """Removes what the case before left behind. Only for the virtual machine, where all cases share one disk."""
    for d in ("/srv", "/etc/cron.d", "/root/.ssh", "/root/.ash_history", "/var/log/auth.log"):
        shutil.rmtree(d, ignore_errors=True) if os.path.isdir(d) else os.path.exists(d) and os.unlink(d)
    os.makedirs("/srv")

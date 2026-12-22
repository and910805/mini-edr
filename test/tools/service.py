"""Stands for a web service with a hole that runs commands: starts one command through a shell, as after an exploit."""
import os, subprocess, sys

shell, command = sys.argv[1], os.environ.pop("COMMAND")
try:
    code = subprocess.run([shell, "-c", command], stdin=subprocess.DEVNULL, timeout=12).returncode
except subprocess.TimeoutExpired:
    code = 124
print("\nEXIT", code, flush=True)

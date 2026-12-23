"""Trace the bwrap integration test from its parent, leaving seccomp in force."""
import collections
import glob
import json
import pathlib
import re
import subprocess
import sys

directory = pathlib.Path(sys.argv[1])
directory.mkdir(exist_ok=False)
result = subprocess.run(
    ["strace", "-ff", "-s", "4096", "-e", "trace=execve,execveat,open,openat,openat2",
     "-o", str(directory / "trace"), "cargo", "test", "--locked", "tests::c_oracle",
     "--", "--exact", "--ignored", "--nocapture"],
    stdout=subprocess.PIPE, text=True,
)
print(result.stdout)
result.check_returncode()
expected = collections.defaultdict(list)
for line in result.stdout.splitlines():
    if line.startswith("predict "):
        prediction = json.loads(line[8:])
        expected[prediction["exe"]].append(set(prediction["paths"] + prediction["libs"]))
if len(expected["/usr/bin/cat"]) != 32:
    raise RuntimeError("missing random trials")
for path in glob.glob(str(directory / "trace.*")):
    commands = pathlib.Path(path).read_text().splitlines()
    worker = False
    actual = set()
    executable = None
    for line in commands:
        if not re.search(r' = [0-9]+$', line):
            continue
        if line.startswith(("execve(", "execveat(")):
            name = line.split('"')[1]
            if name == "/restricted/worker":
                worker = True
                continue
            if executable:
                raise RuntimeError(f"unexpected additional exec: {line}")
            if name in expected:
                executable = name
            elif worker:
                raise RuntimeError(f"unexpected worker exec: {line}")
        elif executable and line.startswith(("open(", "openat(", "openat2(")):
            actual.add(line.split('"')[1])
    if executable:
        candidates = expected[executable]
        for i, allowed in enumerate(candidates):
            if actual <= allowed:
                candidates.pop(i)
                break
        else:
            raise RuntimeError(f"unexpected file access in {path}: {actual}")
if any(expected.values()):
    raise RuntimeError(f"missing commands: {expected}")
print("All predicted commands observed and all successful opens matched.")

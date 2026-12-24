"""Run just the test executable under strace. Predict runtime files before launch."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

directory = Path(sys.argv[1])
directory.mkdir(exist_ok=False)
build = subprocess.check_output(
    ["cargo", "test", "--locked", "--no-run", "--message-format=json"], text=True
)
binary, = [row["executable"] for row in map(json.loads, build.splitlines())
           if row.get("executable") and row["profile"]["test"]]
runtime = {}
for exe in ("/usr/bin/cat", "/usr/bin/wc"):
    deps = subprocess.check_output(["/usr/bin/ldd", exe], env={}, text=True)
    runtime[exe] = {s for s in deps.split() if s.startswith("/")} | {"/etc/ld.so.cache"}
print("Runtime dependencies", runtime)
result = subprocess.run(
    ["strace", "-ff", "-s", "4096", "-e", "trace=execve,execveat,open,openat,openat2",
     "-o", str(directory / "trace"), binary, "tests::c_oracle",
     "--exact", "--ignored", "--nocapture"],
    stdout=subprocess.PIPE, text=True, check=True,
)
print(result.stdout)
expected = Counter()
for line in result.stdout.splitlines():
    if line.startswith("predict "):
        prediction = json.loads(line[8:])
        expected[prediction["exe"], tuple(prediction["paths"])] += 1
if sum(n for (exe, _), n in expected.items() if exe == "/usr/bin/cat") != 32:
    raise RuntimeError("missing random trials")
actual = Counter()
for path in directory.glob("trace.*"):
    executable = None
    files = set()
    for line in path.read_text().splitlines():
        if not re.search(r' = [0-9]+$', line):
            continue
        if line.startswith(("execve(", "execveat(")):
            name = line.split('"')[1]
            if executable or name not in {*runtime, binary}:
                raise RuntimeError(f"unexpected exec: {line}")
            executable = name
        elif executable in runtime and line.startswith(("open(", "openat(", "openat2(")):
            files.add(line.split('"')[1])
    if executable in runtime:
        actual[executable, tuple(sorted(files - runtime[executable]))] += 1
if expected != actual:
    raise RuntimeError(f"unexpected {actual - expected}, missing {expected - actual}")
print(f"Matched {sum(actual.values())} execs and all successful child opens in 32 trials.")

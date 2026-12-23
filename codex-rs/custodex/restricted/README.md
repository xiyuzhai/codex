# codex-restricted

Experimental Linux runner. **Do not use it for untrusted work until sandbox and
end-to-end acceptance have passed on the deployment machine.** The ordinary
Codex binary is unaffected. This is a dedicated Responses API agent loop with
Codex's streaming patch parser and a stricter derivative of its Bash parser.
It does not launch codex exec, read Codex login/configuration or use the stock
Codex session engine. The parent needs OPENAI_API_KEY and access to the
Responses endpoint. Only the parent handles the token. Treat event logs as
private because they include responses, tool calls and tool output.

## Build and run

From the checkout, with stable Rust, Linux aarch64 or x86_64, Bubblewrap at
/usr/bin/bwrap, /usr/bin/ldd, openat2, Landlock, seccomp and user namespaces
available, build and test the nested Cargo workspace.

```sh
cd codex-rs/custodex/restricted
export RUSTUP_TOOLCHAIN=stable
cargo build --release --locked -j 4
cargo build --locked -j 4
cargo test --locked
bash tests/lean.sh   # put the real Lean 4.36 bin directory first in PATH
```

Use a dedicated cgroup v2 with memory.max and pids.max at or below the
declared limits. Provide a dedicated bounded tmpfs for each workspace with
total capacity within the disk limit. The runner verifies these prerequisites
and exits on failure. It does not provision them. Avoid nested host mounts
in any workspace. Use a fresh workspace with no concurrent writers. Keep
policy files, tools, dependencies, input, task and output under operator
control. Use real paths, with no aliases or symlinks. Only trusted ELF
executables are supported. Library discovery uses host ldd on those files.

Edit example.lisp and base.lisp, provision the directories and write brief.md.
Use a fresh output directory outside every input and workspace root.

```sh
mkdir -m 700 result
target/release/codex-restricted run --policy example.lisp \
  --model gpt-6-luna --task brief.md --out result
```

Success writes answer.txt and events.jsonl. Inspect the exit code and the
final event. Argument and policy errors can occur before logging starts.
Probe failures, refusal overflow and deadlines terminate the run. Tool errors
go back to the model for correction. The loop has no fixed turn limit.

## Policy surface

Each file has a named policy form. Includes are relative to their parent and
add declarations. Duplicates, cycles, traversal and overlapping roots are
rejected. All six limits are required. Bare sizes are bytes and G means GiB.
The first write root is the default working directory. Write roots are also
readable. Only listed tools are registered. No MCP, profiles, skills, hooks,
subagents, session resume, image viewer, arbitrary stdin or escalation flags.

* read_file takes path and optional inclusive start/end line numbers. grep
  performs literal substring search in one file. list_dir takes path.
* apply_patch accepts standard Codex Add File and Update File hunks with
  exact context. Parent directories must exist. Moves and deletes are disabled.
  Multi-file writes are not transactional.
* For Lean, edit lean.example.lisp. Pin the real compiler and Lake binaries
  with sha256sum, never elan shims. Supply three trusted configuration files
  plus regular placeholder files with the same names in the first write root.
  The trusted files are mounted over those placeholders. Only TOML projects
  are supported. Declare trusted, prebuilt import roots and allowed module
  names. The embedded Guard.lean uses the toolchain parser without elaborating
  task commands. Lake scans workspace Lean sources before building. This
  conservative guard can reject valid Lean. It cannot certify arbitrary
  tactics, dependency loading, or that the entire build graph uses only
  trusted precompiled inputs.
* For command mode explicitly add (tools exec_command) and an exec block.
  Program names are limited to cat, wc, head, sort, uniq, true, false, lean
  and lake. An example program is
  `(program "/usr/bin/cat" (sha256 "HEX") (argv (seq (path read ""))))`.
  Grammar tokens are exact quoted literals including flags, (target),
  (path read ".suffix"), (path write ".suffix") and one trailing (opt ...).
  No scripts. A command must use a bare program name. Separate operators
  with spaces. Supported operators are |, &&, ||, <, >, >> and 2>&1.
  Compiler commands additionally require the corresponding builtin tool.
  Each segment is checked again immediately before execution.
* Workspace content remains untrusted. Never execute generated files or
  invoke a checker, Git or build system on this output outside isolation.

## Verification

The normal tests include data-driven command refusals, the Bash node-kind
gate, policy errors, patch parser and file tools, and separate kernel filter
checks. Run integration tests explicitly with a matching debug binary,
TMPDIR on a size-limited tmpfs and the cgroup above. The oracle uses parent
strace so the worker's ptrace restriction stays in force.

```sh
bash tests/startup.sh
cargo test --locked tests::b_startup -- --ignored --nocapture
python3 tests/oracle.py /tmp/new-trace-directory
LEAN_ROOT=/opt/lean cargo test --locked tests::e_sandbox -- --ignored --nocapture
```

The startup test checks the isolation probes. It does not implement the full
L2-disabled attack corpus. The oracle samples cat and wc and compares their
successful opens and execs. Neither substitutes for the full Luna comparison.

# codex-restricted

This Linux runner starts the fork's Codex app server over stdio, using the
native ChatGPT login at ~/.codex/auth.json. A private temporary home keeps
ambient configuration and project instructions out of the session. The
runner requires confirmation of an ephemeral dynamic-only thread and the
requested model before submitting the task. Codex core handles the agent
loop. Each dynamic tool uses the restricted_ prefix and passes through Rust
validation and dispatch. There is no alternate shell or API-key loop.

**Static checks only.** Tools run directly on the host. Use trusted inputs,
toolchains, policies and precompiled dependencies in fresh directories with
no concurrent writers. A permitted binary or tactic can have effects beyond
its declared arguments. The network deny field excludes network tools but
cannot block sockets. Only max-refusals is enforced by the session. Memory,
disk, process and timeout fields remain part of the policy format for
compatibility. Provision any needed resource limits externally.

## Build and run

Use stable Rust, Linux with openat2, and the normal Codex build dependencies
including OpenSSL development headers. Build both binaries from this branch.
The fork version matters for the server's model catalog.

```sh
cd codex-rs
export RUSTUP_TOOLCHAIN=stable CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked -j 6 -p codex-app-server --bin codex-app-server
cd custodex/restricted
cargo build --release --locked
ln -sf "$(realpath ../../target/debug/codex-app-server)" target/release/codex-app-server
cargo test --locked
```

Edit example.lisp and base.lisp, provision the directories and write brief.md.
Use a fresh output directory outside every input and workspace root.

```sh
mkdir -m 700 result
target/release/codex-restricted run --policy example.lisp \
  --model gpt-6-luna --task brief.md --out result
```

Success writes answer.txt and events.jsonl. Inspect the exit code and the
final event. Argument and policy errors can occur before logging starts.
Refusal overflow terminates the run. Keep the logs private. Tool errors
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
  and identical regular copies in the first write root. The runner checks
  their digests before each build. Only TOML projects
  are supported. Declare trusted, prebuilt import roots and allowed module
  names. The guard loads these modules for their parser extensions.
  The embedded Guard.lean uses the toolchain parser without elaborating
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
* Review outputs before downstream use. Treat generated code as untrusted.

## Verification

The unit suite includes denial fixtures, grammar node checks, startup
validation and file operations. Legacy sandbox probes are test-only. The
startup script runs two live sessions using the local login. The oracle
compares randomized cat and wc pipelines against strace.

```sh
bash tests/startup.sh
python3 tests/oracle.py /tmp/new-trace-directory
LEAN_ROOT=/opt/lean cargo test --locked tests::e_host -- --ignored --nocapture
LEAN_SYSROOT=/opt/lean PATH=/opt/lean/bin:$PATH bash tests/lean.sh
```

The tracked Linux aarch64 runner in bin also needs a sibling codex-app-server
built as above. The app server is too large to track here. The client uses
the fork's codex_exec protocol identity with title codex-restricted.

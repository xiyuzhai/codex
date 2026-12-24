# codex-restricted

This Linux runner starts the fork's Codex app server over stdio, using the
native ChatGPT login at ~/.codex/auth.json. A private temporary home keeps
ambient configuration and project instructions out of the session. The
runner requires confirmation of an ephemeral dynamic-only thread and the
requested model before submitting the task. Codex core handles the agent
loop. After model/list the runner reads the requested model's full instruction
template from the private server catalog and supplies it to the isolated
thread. A missing catalog or prompt stops startup. Each dynamic tool uses the restricted_ prefix and passes through Rust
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

## Session parity

Version 0.5 sends the user thread source, exec turn trigger and the standard
access program when listed for the model. The catalog event logs defaults.
Effort, summary and verbosity remain under Codex core control. The runner
submits a separate user environment message before the task, using the first
write root, local date and system time zone. It describes this Linux host's
bash shell and disabled OS sandbox. The actual tool list and policy determine
which operations are available. The app server stays in its private home and
receives no local executors. Use a UTF-8 workspace path and a configured
system time zone.

To compare captures, point each client at a controlled loopback Responses
fixture with the same frozen model catalog and identical task. Keep the
bodies private and discard authentication headers. Select the first
generating response.create frame from each connection, skipping empty
generate=false prewarms. Run the following from this directory.

```sh
python3 tests/compare_requests.py stock.json restricted.json "$stock_root" "$restricted_root"
```

This checks generation fields, base text, environment, task, stable turn
metadata and the restricted function namespace. Tool declarations, related
developer messages, per-message provenance and transport identifiers differ.
Use the live startup test to check actual dispatch.

## Policy surface

Each file has a named policy form. Includes are relative to their parent and
add declarations. Duplicate definitions, cycles and traversal are rejected.
A read root makes every path beneath it read-only even when a write root
covers the same path. Lake requires a project disjoint from read roots
because its output paths are implicit. All six limits are required. Bare sizes are bytes and G means GiB.
The first write root is the default working directory. Write roots are also
readable. Only listed tools are registered. No MCP, profiles, skills, hooks,
subagents, session resume, image viewer, arbitrary stdin or escalation flags.

* read_file takes path and optional inclusive start/end line numbers. grep
  performs literal substring search in one file. list_dir takes path.
* apply_patch accepts standard Codex Add File and Update File hunks with
  exact context. Parent directories must exist. Moves and deletes are disabled.
  Multi-file writes are not transactional.
* Optional lean_search takes path and a Rust regex pattern. It searches a
  single Lean file or traverses a directory in sorted order for .lean files,
  skipping symlinks. Narrow the query if results exceed 200 hits or about
  32 KB. This tool can read all declared roots, including dependencies.
* Optional lean_edit requires both apply_patch and lean_check. Pass file
  and text to create or overwrite a .lean file. Include old to replace one
  exact, unique substring instead. The edit persists even if the guard or
  compiler rejects the source. The tool runs the same guarded lean_check
  immediately. Both tools flag Lean failures and common sorry diagnostics,
  and summarize errors before long output. Use an independent checker for
  the required statement and axioms. A successful tool call only means
  that the tool executed.
* Events include cumulative token usage when supplied by the app server.
  Use the last usage record for totals. Keep logs private as they also
  contain tool arguments and file contents.
* For Lean, edit lean.example.lisp. Pin the real compiler and Lake binaries
  with sha256sum, never elan shims. Supply three trusted configuration files
  and identical regular copies in the first write root. The runner checks
  their digests before each build. Only TOML projects
  are supported. Declare trusted, prebuilt import roots and allowed module
  names. The guard loads these modules for their parser extensions.
  The embedded Guard.lean uses the toolchain parser without elaborating
  task commands. Declaration docstrings work on both Lean 4.35 and 4.36.
  Supported modifiers include private, protected, noncomputable, partial
  and plain simp and reducible attributes. Built-in #print commands include
  #print axioms. Lake scans workspace Lean sources before building. This
  conservative guard can reject valid Lean. It cannot certify arbitrary
  tactics, dependency loading, or that the entire build graph uses only
  trusted precompiled inputs.
* For command mode explicitly add (tools exec_command) and an exec block.
  Programs are trusted native ELF files keyed by basename and pinned by
  absolute path and SHA-256. Scripts are unsupported. Choose programs and
  arguments carefully. Interpreters, programs that invoke other commands,
  environment variables that load code, and flags with implicit file access
  can defeat your policy. Use only trusted fixed environment values. Keys
  use ASCII letters, digits and underscores and cannot start with a digit.
  No parent environment is inherited by tool commands.

  ```lisp
  (program "/usr/bin/sort" (sha256 "HEX")
    (argv (seq (opt "-ru") (opt (flag "--output" (path write ".txt")))
               (opt "--") (path read ".txt"))))
  ```

  Each seq entry matches in order. Use exact quoted literals for switches,
  including combined short options and --. Values can be literals, (target),
  (path read ".suffix") or (path write ".suffix"). A typed flag consumes
  its exact name and a value, separately or joined with =. An opt wraps
  one entry anywhere in the sequence. Avoid ambiguous signatures. Use path
  types for all file operands so the runner can check and normalize them.
  Use a bare program name. Separate operators with spaces. Supported
  operators are |, &&, ||, <, >, >> and 2>&1. Compiler commands additionally
  require the corresponding builtin tool. Syntax is checked up front.
  Only selected pipelines are analyzed, immediately before execution.
  If a later check fails, earlier effects remain.
* Review outputs before downstream use. Treat generated code as untrusted.

## Verification

The unit suite includes denial fixtures, grammar node checks, startup
validation and file operations. Legacy sandbox probes are test-only. The
startup script runs two live sessions using the local login. The oracle
compares randomized cat and wc pipelines against strace.

```sh
bash tests/startup.sh
python3 tests/oracle.py /tmp/new-trace-directory
for version in 4.35.0 4.36.0; do
  export LEAN_ROOT="$HOME/.elan/toolchains/leanprover--lean4---v$version"
  LEAN_TOOLCHAIN="leanprover/lean4:v$version" cargo test --locked tests::e_ -- --include-ignored --nocapture
  LEAN_SYSROOT="$LEAN_ROOT" PATH="$LEAN_ROOT/bin:$PATH" bash tests/lean.sh
done
```

The tracked Linux aarch64 runner in bin also needs a sibling codex-app-server
built as above. The app server is too large to track here. The client uses
the fork's codex_exec protocol identity with title codex-restricted.

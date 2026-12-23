use crate::{
    analyse::AnalysedCommand,
    policy::{Policy, digest},
    tools,
};
use anyhow::{Context, Result, bail, ensure};
use landlock::{
    AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn resources(p: &Policy) -> Result<()> {
    let group = fs::read_to_string("/proc/self/cgroup")?;
    let base = Path::new("/sys/fs/cgroup").join(
        group
            .trim()
            .strip_prefix("0::/")
            .context("need unified cgroup v2")?,
    );
    for (key, file) in [("memory", "memory.max"), ("pids", "pids.max")] {
        let n = fs::read_to_string(base.join(file))?;
        ensure!(
            n.trim().parse::<u64>().is_ok_and(|n| n <= p.limits[key]),
            "cgroup {file} exceeds policy"
        );
    }
    let mut budget = p.limits["disk"];
    for d in &p.write {
        let path = std::ffi::CString::new(d.as_os_str().as_encoded_bytes())?;
        let mut s = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: statfs initializes the buffer on success.
        ensure!(
            unsafe { libc::statfs(path.as_ptr(), s.as_mut_ptr()) } == 0,
            "statfs"
        );
        let s = unsafe { s.assume_init() };
        ensure!(
            s.f_type == libc::TMPFS_MAGIC && s.f_blocks > 0,
            "write roots require size-limited tmpfs"
        );
        budget = budget
            .checked_sub(s.f_blocks.checked_mul(s.f_bsize as u64).context("size")?)
            .context("disk limit")?;
    }
    Ok(())
}
pub fn dependencies(p: &Policy) -> Result<BTreeSet<PathBuf>> {
    let mut libs = BTreeSet::new();
    for file in std::iter::once(std::env::current_exe()?)
        .chain(p.programs.values().map(|pr| pr.path.clone()))
    {
        let mut magic = [0; 4];
        fs::File::open(&file)?.read_exact(&mut magic)?;
        ensure!(&magic == b"\x7fELF", "only trusted ELF programs");
        let out = Command::new("/usr/bin/ldd")
            .env_clear()
            .arg(&file)
            .output()?;
        ensure!(out.status.success(), "ldd failed");
        for line in std::str::from_utf8(&out.stdout)?.lines() {
            ensure!(!line.contains("not found"), "missing library");
            if let Some(path) = line.split_whitespace().find(|s| s.starts_with('/')) {
                let mut normalized = PathBuf::new();
                for c in Path::new(path).components() {
                    if c == std::path::Component::ParentDir {
                        normalized.pop();
                    } else {
                        normalized.push(c)
                    }
                }
                let real = normalized.canonicalize()?;
                ensure!(
                    real == Path::new(path).canonicalize()?,
                    "ambiguous loader path"
                );
                let path = normalized;
                ensure!(
                    !p.write.iter().any(|d| real.starts_with(d)),
                    "library in write root"
                );
                libs.insert(path);
            }
        }
    }
    Ok(libs)
}
pub fn invoke(
    p: &Policy,
    libs: &BTreeSet<PathBuf>,
    tool: &str,
    args: &Value,
    deadline: Instant,
) -> Result<String> {
    invoke_with(Path::new("/usr/bin/bwrap"), p, libs, tool, args, deadline)
}
fn invoke_with(
    exe: &Path,
    p: &Policy,
    libs: &BTreeSet<PathBuf>,
    tool: &str,
    args: &Value,
    deadline: Instant,
) -> Result<String> {
    let mut b = Command::new(exe);
    b.env_clear().args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-net",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        "67108864",
        "--tmpfs",
        "/tmp",
    ]);
    for path in p
        .read
        .iter()
        .chain(libs)
        .chain(p.programs.values().map(|v| &v.path))
    {
        if !p
            .read
            .iter()
            .any(|root| path != root && path.starts_with(root))
        {
            b.arg("--ro-bind").arg(path).arg(path);
        }
    }
    for path in &p.write {
        b.arg("--bind").arg(path).arg(path);
    }
    for source in p.pins.keys() {
        let dest = p.write[0].join(source.file_name().context("pin filename")?);
        ensure!(
            dest.symlink_metadata()?.is_file(),
            "pin requires a regular placeholder"
        );
        b.arg("--ro-bind").arg(source).arg(dest);
    }
    #[cfg(test)]
    let worker = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug/codex-restricted");
    #[cfg(not(test))]
    let worker = std::env::current_exe()?;
    let mut guard = tempfile::NamedTempFile::new()?;
    guard.write_all(include_bytes!("../Guard.lean"))?;
    b.arg("--ro-bind")
        .arg(guard.path())
        .arg("/restricted/Guard.lean")
        .arg("--ro-bind")
        .arg(worker)
        .arg("/restricted/worker")
        .args(["--remount-ro", "/", "--chdir"])
        .arg(&p.write[0])
        .args(["--", "/restricted/worker"]);
    let req = serde_json::to_vec(&(p, tool, args))?;
    let mut child = b
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("bwrap required")?;
    let mut input = child.stdin.take().context("stdin")?;
    let _writer = std::thread::spawn(move || input.write_all(&req));
    let mut stdout = child.stdout.take().context("stdout")?;
    let mut stderr = child.stderr.take().context("stderr")?;
    let response = std::thread::spawn(move || {
        let mut s = String::new();
        stdout.read_to_string(&mut s).map(|_| s)
    });
    let errors = std::thread::spawn(move || {
        let mut s = String::new();
        stderr.read_to_string(&mut s).map(|_| s)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline || start.elapsed().as_secs() >= p.limits["cmd-timeout"] {
            child.kill()?;
            child.wait()?;
            bail!("sandbox timeout")
        }
        std::thread::sleep(Duration::from_millis(10))
    };
    let err = errors.join().map_err(|_| anyhow::anyhow!("stderr"))??;
    ensure!(status.success(), "sandbox failed {status}: {err}");
    let s = response.join().map_err(|_| anyhow::anyhow!("stdout"))??;
    let v: Value = serde_json::from_str(&s)?;
    if let Some(e) = v["error"].as_str() {
        bail!("{e}")
    }
    Ok(v["result"]
        .as_str()
        .context("invalid sandbox response")?
        .into())
}
fn restrict(p: &Policy) -> Result<()> {
    use libc::*;
    let denied = [
        SYS_socket,
        SYS_socketpair,
        SYS_connect,
        SYS_bind,
        SYS_listen,
        SYS_accept,
        SYS_accept4,
        SYS_ptrace,
        SYS_mount,
        SYS_umount2,
        SYS_pivot_root,
        SYS_unshare,
        SYS_setns,
        SYS_io_uring_setup,
        SYS_io_uring_enter,
        SYS_io_uring_register,
        SYS_bpf,
        SYS_keyctl,
        SYS_add_key,
        SYS_request_key,
        SYS_memfd_create,
        SYS_open_tree,
        SYS_move_mount,
        SYS_fsopen,
        SYS_mount_setattr,
        SYS_process_vm_writev,
        SYS_process_vm_readv,
        SYS_perf_event_open,
    ];
    let bpf: BpfProgram = SeccompFilter::new(
        denied.into_iter().map(|n| (n, vec![])).collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(EPERM as u32),
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter(&bpf)?;
    let mut rules = Ruleset::default()
        .handle_access(AccessFs::Execute)?
        .create()?;
    // Landlock also checks the interpreter of dynamically linked ELF files.
    for loader in ["/lib/ld-linux-aarch64.so.1", "/lib64/ld-linux-x86-64.so.2"] {
        if Path::new(loader).exists() {
            rules = rules.add_rule(PathBeneath::new(PathFd::new(loader)?, AccessFs::Execute))?;
        }
    }
    for prog in p.programs.values() {
        ensure!(digest(&prog.path)? == prog.hash, "program changed");
        rules = rules.add_rule(PathBeneath::new(
            PathFd::new(&prog.path)?,
            AccessFs::Execute,
        ))?;
    }
    ensure!(
        rules.restrict_self()?.ruleset == RulesetStatus::FullyEnforced,
        "Landlock execute required"
    );
    Ok(())
}
fn probe(p: &Policy, ssh: &str) -> Result<String> {
    ensure!(
        fs::File::open("/etc/passwd").is_err() && fs::read_dir(ssh).is_err(),
        "protected files visible"
    );
    ensure!(
        std::net::TcpListener::bind("127.0.0.1:0").is_err(),
        "network enabled"
    );
    for d in &p.read {
        ensure!(
            tempfile::NamedTempFile::new_in(d).is_err(),
            "read mount writable"
        )
    }
    for d in &p.write {
        let tmp = tempfile::tempdir_in(d)?;
        let f = tmp.path().join("probe");
        fs::copy("/restricted/worker", &f)?;
        fs::set_permissions(&f, fs::Permissions::from_mode(0o700))?;
        let denied = Command::new(f)
            .env_clear()
            .status()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        ensure!(denied, "write execution not denied")
    }
    Ok("isolated".into())
}
pub fn worker() -> Result<()> {
    let (p, name, args): (Policy, String, Value) = serde_json::from_reader(std::io::stdin())?;
    restrict(&p)?;
    let result = if name == "@probe" {
        probe(&p, args["ssh"].as_str().context("probe")?)
    } else {
        tools::dispatch(&p, &name, &args)
    };
    let v = match result {
        Ok(s) => json!({"result":s.chars().take(65536).collect::<String>()}),
        Err(e) => json!({"error":format!("{e:#}")}),
    };
    serde_json::to_writer(std::io::stdout(), &v)?;
    Ok(())
}
fn guard(p: &Policy, path: &Path) -> Result<()> {
    let lean = p.programs.get("lean").context("lean program required")?;
    let out = Command::new(&lean.path)
        .env_clear()
        .envs(&p.env)
        .current_dir("/restricted")
        .args(["--run", "/restricted/Guard.lean"])
        .arg(path)
        .args(&p.imports)
        .output()?;
    ensure!(
        out.status.success(),
        "Lean static check rejected: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}
fn guard_lake(p: &Policy, cwd: &Path) -> Result<()> {
    ensure!(cwd == p.write[0], "fixed Lake project required");
    for name in ["lakefile.toml", "lake-manifest.json", "lean-toolchain"] {
        let (path, h) = p
            .pins
            .iter()
            .find(|(k, _)| k.ends_with(name))
            .context("missing project pin")?;
        ensure!(
            digest(&cwd.join(path.file_name().context("pin")?))? == *h,
            "project hash mismatch"
        )
    }
    ensure!(
        !cwd.join("lakefile.lean").try_exists()?,
        "only pinned TOML projects"
    );
    let mut todo = vec![cwd.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(dir)? {
            let e = entry?;
            let t = e.file_type()?;
            ensure!(!t.is_symlink(), "symlink in project");
            if t.is_dir() {
                todo.push(e.path())
            } else if e.path().extension().is_some_and(|s| s == "lean") {
                guard(p, &e.path())?
            }
        }
    }
    Ok(())
}
pub fn execute(p: &Policy, cwd: &Path, cmds: &[AnalysedCommand<'_>]) -> Result<(bool, String)> {
    for cmd in cmds {
        let path = &cmd.program().path;
        if path.ends_with("lean") {
            guard(p, Path::new(&cmd.args()[0]))?
        }
        if path.ends_with("lake") {
            guard_lake(p, cwd)?
        }
        ensure!(
            cmds.len() == 1 || !(path.ends_with("lean") || path.ends_with("lake")),
            "compiler pipeline denied"
        );
    }
    let mut children = vec![];
    let mut previous = None;
    let (mut reader, writer) = std::io::pipe()?;
    let output = std::thread::spawn(move || {
        let mut buf = vec![];
        (&mut reader).take(256 * 1024).read_to_end(&mut buf)?;
        std::io::copy(&mut reader, &mut std::io::sink()).map(|_| buf)
    });
    for (i, cmd) in cmds.iter().enumerate() {
        let mut c = Command::new(&cmd.program().path);
        c.env_clear().envs(&p.env).current_dir(cwd).args(cmd.args());
        let stdin = if let Some(f) = cmd.input() {
            ensure!(i == 0, "pipeline input conflict");
            Stdio::from(tools::redirect(p, f, None)?)
        } else {
            previous.take().unwrap_or_else(Stdio::null)
        };
        c.stdin(stdin);
        if let Some((f, append)) = cmd.output() {
            ensure!(i + 1 == cmds.len(), "pipeline output conflict");
            let file = tools::redirect(p, f, Some(*append))?;
            if cmd.merge() {
                c.stderr(file.try_clone()?);
            }
            c.stdout(file);
        } else if i + 1 < cmds.len() {
            let (r, w) = std::io::pipe()?;
            if cmd.merge() {
                c.stderr(w.try_clone()?);
            }
            c.stdout(w);
            previous = Some(Stdio::from(r));
        } else {
            c.stdout(writer.try_clone()?);
            if cmd.merge() {
                c.stderr(writer.try_clone()?);
            }
        }
        if !cmd.merge() {
            c.stderr(writer.try_clone()?);
        }
        children.push(c.spawn()?);
    }
    drop(writer);
    let mut code = None;
    for mut child in children {
        code = Some(child.wait()?)
    }
    let status = code.context("empty pipeline")?;
    let data = output
        .join()
        .map_err(|_| anyhow::anyhow!("output thread"))??;
    Ok((
        status.success(),
        format!("{status}\n{}\n", String::from_utf8_lossy(&data)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn d_missing_and_visible() {
        let d = tempfile::tempdir().unwrap();
        let p = Policy {
            write: vec![d.path().to_owned()],
            ..Policy::default()
        };
        let err = invoke_with(
            &d.path().join("missing"),
            &p,
            &BTreeSet::new(),
            "@probe",
            &json!({}),
            Instant::now(),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "bwrap required");
        println!("missing bwrap: {err:#}");
        // Intentionally run the read probe in a normal test process, where a
        // protected directory is visible. It must stop before any subsequent probe.
        let err = probe(&p, d.path().to_str().unwrap()).unwrap_err();
        assert_eq!(err.to_string(), "protected files visible");
        println!("successful read probe rejected: {err}");
    }
    #[test]
    fn b_kernel_filters() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("probe");
        fs::copy("/usr/bin/true", &f).unwrap();
        let mut p = Policy::default();
        let path = PathBuf::from("/usr/bin/true");
        p.programs.insert(
            "true".into(),
            crate::policy::Program {
                hash: digest(&path).unwrap(),
                path,
                args: vec![],
            },
        );
        // Filters apply to this test thread and its children only.
        restrict(&p).unwrap();
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
        let result = Command::new(f).env_clear().status().unwrap_err();
        assert_eq!(result.kind(), std::io::ErrorKind::PermissionDenied);
        println!("seccomp denied socket, Landlock denied executable copy: {result}");
        assert!(
            Command::new("/usr/bin/true")
                .env_clear()
                .status()
                .unwrap()
                .success()
        );
    }
}

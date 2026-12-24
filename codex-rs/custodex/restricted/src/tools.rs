use crate::{
    analyse, parser::Hunk, policy::Policy, sandbox, streaming_parser::StreamingPatchParser,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
};

pub fn fields(tool: &str) -> Option<&'static [&'static str]> {
    Some(match tool {
        "read_file" => &["path", "start", "end"],
        "list_dir" => &["path"],
        "grep" | "lean_search" => &["path", "pattern"],
        "lean_edit" => &["file", "text", "old"],
        "apply_patch" => &["patch"],
        "lean_check" => &["file"],
        "lake_build" => &["target"],
        "exec_command" => &["cmd", "workdir"],
        _ => return None,
    })
}
pub fn validate(p: &Policy, name: &str, args: &Value) -> Result<()> {
    ensure!(p.tools.contains(name), "tool denied: {name}");
    let keys = fields(name).context("unknown tool")?;
    for (k, v) in args.as_object().context("expected object")? {
        ensure!(
            keys.contains(&k.as_str())
                && if matches!(k.as_str(), "start" | "end") {
                    v.is_u64()
                } else {
                    v.is_string()
                },
            "unexpected parameter {k}"
        )
    }
    Ok(())
}
fn open(p: &Policy, path: &Path, flags: i32) -> Result<File> {
    let write = flags & libc::O_WRONLY != 0;
    if write {
        p.resolve(path, path.to_str().context("unicode")?, true)?;
    }
    let root = p
        .write
        .iter()
        .chain(p.read.iter().filter(|_| !write))
        .find(|d| path.starts_with(d))
        .context("outside roots")?;
    let dir = File::open(root)?;
    let rel = path.strip_prefix(root)?;
    let s = CString::new(if rel.as_os_str().is_empty() {
        b"."
    } else {
        rel.as_os_str().as_encoded_bytes()
    })?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64;
    if flags & libc::O_CREAT != 0 {
        how.mode = 0o600
    }
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: live directory fd, NUL-terminated relative path, initialized open_how.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            s.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}
pub fn redirect(p: &Policy, path: &Path, append: Option<bool>) -> Result<File> {
    let flags = match append {
        None => libc::O_RDONLY,
        Some(a) => libc::O_CREAT | libc::O_WRONLY | if a { libc::O_APPEND } else { libc::O_TRUNC },
    };
    let f = open(p, path, flags)?;
    ensure!(f.metadata()?.is_file(), "regular file required");
    Ok(f)
}
fn read(p: &Policy, path: &Path) -> Result<String> {
    let f = redirect(p, path, None)?;
    ensure!(f.metadata()?.len() <= 8 << 20, "file too large");
    let mut s = String::new();
    f.take(8 << 20).read_to_string(&mut s)?;
    Ok(s)
}
fn patch(p: &Policy, cwd: &Path, text: &str) -> Result<String> {
    let mut parser = StreamingPatchParser::default();
    parser.push_delta(text)?;
    let hunks = parser.finish()?;
    ensure!(
        parser.environment_id().is_none() && !hunks.is_empty(),
        "invalid patch"
    );
    let mut changes = vec![];
    for h in hunks {
        let (path, data, flags) = match h {
            Hunk::AddFile { path, contents } => (path, contents, libc::O_CREAT | libc::O_EXCL),
            Hunk::UpdateFile {
                path,
                move_path: None,
                chunks,
            } => {
                let target = p.resolve(cwd, path.to_str().context("path")?, true)?;
                let old = read(p, &target)?;
                let mut lines: Vec<_> = old.lines().map(String::from).collect();
                let mut at = 0;
                for c in chunks {
                    if let Some(ctx) = c.change_context {
                        at += lines[at..]
                            .iter()
                            .position(|l| *l == ctx)
                            .context("context missing")?
                            + 1
                    }
                    let n = c.old_lines.len();
                    let i = if n == 0 {
                        lines.len()
                    } else {
                        (at..=lines.len())
                            .find(|i| {
                                lines.get(*i..*i + n) == Some(&c.old_lines)
                                    && (!c.is_end_of_file || i + n == lines.len())
                            })
                            .with_context(|| format!("chunk mismatch in {} after line {at}, expected {:?}. Re-read the file before retrying.",path.display(), c.old_lines.first()))?
                    };
                    at = i + c.new_lines.len();
                    lines.splice(i..i + n, c.new_lines);
                }
                (
                    path,
                    if lines.is_empty() {
                        String::new()
                    } else {
                        lines.join("\n") + "\n"
                    },
                    libc::O_TRUNC,
                )
            }
            Hunk::DeleteFile { path } => bail!("deletion disabled: {}", path.display()),
            _ => bail!("moves disabled"),
        };
        let target = p.resolve(cwd, path.to_str().context("path")?, true)?;
        changes.push((target, data, flags));
    }
    for (target, data, flags) in changes {
        open(p, &target, flags | libc::O_WRONLY)?.write_all(data.as_bytes())?
    }
    Ok("patch applied".into())
}
// Traverse by directory descriptor. Never follow links or open special files.
fn search(p: &Policy, cwd: &Path, path: &str, pattern: &str) -> Result<String> {
    let re = regex::Regex::new(pattern)?;
    let mut pending = vec![p.resolve(cwd, path, false)?];
    let mut output = String::new();
    let mut count = 0;
    while let Some(next) = pending.pop() {
        if next.is_dir() {
            let dir = open(p, &next, libc::O_DIRECTORY)?;
            let mut children = vec![];
            for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
                let entry = entry?;
                let ty = entry.file_type()?;
                let child = next.join(entry.file_name());
                if ty.is_dir() || (ty.is_file() && child.extension().is_some_and(|x| x == "lean")) {
                    children.push(child);
                }
            }
            children.sort_unstable();
            pending.extend(children.into_iter().rev());
        } else {
            ensure!(
                next.extension().is_some_and(|x| x == "lean") && next.is_file(),
                "expected Lean source"
            );
            let label = next.strip_prefix(cwd).unwrap_or(&next).display();
            for (i, line) in read(p, &next)?.lines().enumerate() {
                if re.is_match(line) {
                    if count >= 200 || output.len() + line.len() > 32000 {
                        output.push_str("Results truncated. Narrow the pattern or path.");
                        return Ok(output);
                    }
                    output.push_str(&format!("{label}:{}:{line}\n", i + 1));
                    count += 1;
                }
            }
        }
    }
    Ok(if output.is_empty() {
        "No matches".into()
    } else {
        output
    })
}

pub fn dispatch(p: &Policy, name: &str, a: &Value) -> Result<String> {
    validate(p, name, a)?;
    let arg = |k: &str| a[k].as_str().with_context(|| format!("missing {k}"));
    let mut cwd = p.write[0].clone();
    if let Some(w) = a["workdir"].as_str() {
        cwd = p.resolve(&cwd, w, false)?;
        ensure!(cwd.is_dir(), "not a directory")
    }
    match name {
        "read_file" | "grep" => {
            let text = read(p, &p.resolve(&cwd, arg("path")?, false)?)?;
            let start = a["start"].as_u64().unwrap_or(1);
            let end = a["end"].as_u64().unwrap_or(u64::MAX);
            ensure!(start > 0 && start <= end, "invalid range");
            let pattern = if name == "grep" { arg("pattern")? } else { "" };
            Ok(text
                .lines()
                .enumerate()
                .filter(|(i, l)| (start..=end).contains(&(*i as u64 + 1)) && l.contains(pattern))
                .map(|(i, l)| format!("{}: {l}", i + 1))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "list_dir" => {
            let d = p.resolve(&cwd, arg("path")?, false)?;
            let file = open(p, &d, libc::O_DIRECTORY)?;
            let mut names = std::fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))?
                .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
                .collect::<std::io::Result<Vec<_>>>()?;
            names.sort();
            Ok(names.join("\n"))
        }
        "lean_search" => search(p, &cwd, arg("path")?, arg("pattern")?),
        "lean_edit" => {
            ensure!(
                p.tools.contains("apply_patch") && p.tools.contains("lean_check"),
                "requires apply_patch and lean_check"
            );
            let file = arg("file")?;
            let target = p.resolve(&cwd, file, true)?;
            ensure!(
                target.extension().is_some_and(|x| x == "lean"),
                "expected .lean file"
            );
            let text = arg("text")?;
            let data = if let Some(old) = a["old"].as_str() {
                let before = read(p, &target)?;
                ensure!(
                    !old.is_empty() && before.match_indices(old).take(2).count() == 1,
                    "old must match exactly once. Re-read the source."
                );
                before.replacen(old, text, 1)
            } else {
                text.to_owned()
            };
            ensure!(data.len() <= 8 << 20, "file too large");
            redirect(p, &target, Some(false))?.write_all(data.as_bytes())?;
            dispatch(p, "lean_check", &serde_json::json!({"file":file}))
                .context("file saved, check denied")
        }
        "apply_patch" => patch(p, &cwd, arg("patch")?),
        "lean_check" | "lake_build" | "exec_command" => {
            let segments = if name == "exec_command" {
                analyse::parse(arg("cmd")?)?
            } else {
                let mut words = if name == "lean_check" {
                    vec!["lean".into(), arg("file")?.into()]
                } else {
                    vec!["lake".into(), "build".into()]
                };
                if let Some(t) = a["target"].as_str() {
                    words.push(t.into())
                }
                vec![analyse::Segment {
                    condition: String::new(),
                    pipeline: vec![words],
                }]
            };
            let check = |segment: &analyse::Segment| {
                segment
                    .pipeline
                    .iter()
                    .map(|w| analyse::analyse(p, &cwd, w))
                    .collect::<Result<Vec<_>>>()
            };
            let mut success = true;
            let mut log = String::new();
            for segment in &segments {
                if (segment.condition == "&&" && !success) || (segment.condition == "||" && success)
                {
                    continue;
                }
                let cmds = check(segment)?;
                let (ok, output) = sandbox::execute(p, &cwd, &cmds)?;
                success = ok;
                log.push_str(&output)
            }
            if name == "lean_check" {
                let status = if !success {
                    "Compilation failed. Fix the errors below."
                } else if log.contains("sorryAx") || log.contains("declaration uses `sorry`") {
                    "Incomplete proof. Replace sorry even though Lean exited successfully."
                } else {
                    "Compiled. Verify the intended statement and axioms."
                };
                let prefix = format!("{}/", cwd.display());
                let diagnostics = log
                    .lines()
                    .filter(|l| l.contains("error:") || l.contains("error("))
                    .take(12)
                    .collect::<Vec<_>>();
                let summary = if log.len() > 4000 && diagnostics.len() > 1 {
                    diagnostics.join("\n") + "\n"
                } else {
                    String::new()
                };
                return Ok(format!("{status}\n{summary}{log}").replace(&prefix, ""));
            }
            Ok(log)
        }
        _ => bail!("tool denied"),
    }
}

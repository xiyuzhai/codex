use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::FileTypeExt,
    path::{Component, Path, PathBuf},
};

#[derive(Debug)]
enum Form {
    Symbol(String),
    Text(String),
    List(Vec<Form>),
}
use Form::*;

fn parse(s: &mut &str, depth: usize) -> Result<Form> {
    ensure!(depth < 64, "policy too deep");
    trim(s);
    if let Some(rest) = s.strip_prefix('(') {
        *s = rest;
        let mut items = vec![];
        loop {
            trim(s);
            if let Some(rest) = s.strip_prefix(')') {
                *s = rest;
                return Ok(List(items));
            }
            items.push(parse(s, depth + 1)?);
        }
    }
    if let Some(rest) = s.strip_prefix('"') {
        let (v, r) = rest.split_once('"').context("unterminated string")?;
        ensure!(
            !v.contains(['\\', '\0', '\n']),
            "escapes/control characters unsupported"
        );
        *s = r;
        return Ok(Text(v.into()));
    }
    let n = s
        .find(|c: char| c.is_whitespace() || "();\"".contains(c))
        .unwrap_or(s.len());
    ensure!(n > 0, "expected atom");
    let (a, r) = s.split_at(n);
    *s = r;
    Ok(Symbol(a.into()))
}
fn trim(s: &mut &str) {
    loop {
        *s = s.trim_start();
        if !s.starts_with(';') {
            return;
        }
        *s = s.split_once('\n').map_or("", |(_, r)| r);
    }
}
impl Form {
    fn parts(&self) -> Result<(&str, &[Form])> {
        if let List(v) = self
            && let [Symbol(k), args @ ..] = v.as_slice()
        {
            Ok((k, args))
        } else {
            bail!("expected keyword list")
        }
    }
    fn string(&self) -> Result<&str> {
        if let Text(s) = self {
            Ok(s)
        } else {
            bail!("expected quoted string")
        }
    }
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum Arg {
    Exact(String),
    Target,
    Flag(String, Box<Arg>),
    File { write: bool, suffix: String },
    Optional(Box<Arg>),
}
fn argument(f: &Form) -> Result<Arg> {
    if let Text(s) = f {
        return Ok(Arg::Exact(s.clone()));
    }
    Ok(match f.parts()? {
        ("target", []) => Arg::Target,
        ("path", [Symbol(mode), Text(ext)]) if matches!(mode.as_str(), "read" | "write") => {
            Arg::File {
                write: mode == "write",
                suffix: ext.clone(),
            }
        }
        ("flag", [Text(name), value])
            if name.starts_with('-')
                && name.len() > 1
                && !name.contains('=')
                && !name.chars().any(char::is_whitespace) =>
        {
            let a = argument(value)?;
            ensure!(
                !matches!(a, Arg::Optional(_) | Arg::Flag(..)),
                "expected flag value type"
            );
            Arg::Flag(name.clone(), Box::new(a))
        }
        ("opt", [inner]) => {
            let a = argument(inner)?;
            ensure!(!matches!(a, Arg::Optional(_)), "nested optional");
            Arg::Optional(Box::new(a))
        }
        _ => bail!("invalid argv grammar"),
    })
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Program {
    pub path: PathBuf,
    pub hash: String,
    pub args: Vec<Arg>,
}
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Policy {
    pub name: String,
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub tools: BTreeSet<String>,
    pub env: BTreeMap<String, String>,
    pub programs: BTreeMap<String, Program>,
    pub limits: BTreeMap<String, u64>,
    pub imports: BTreeSet<String>,
    pub pins: BTreeMap<PathBuf, String>,
}
pub fn digest(path: &Path) -> Result<String> {
    let mut h = Sha256::new();
    std::io::copy(&mut fs::File::open(path)?, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}
fn canonical(s: &str) -> Result<PathBuf> {
    let p = PathBuf::from(s);
    ensure!(
        p.is_absolute() && p.canonicalize()? == p,
        "expected real absolute path {s}"
    );
    Ok(p)
}
fn unique<T: Ord>(set: &mut BTreeSet<T>, v: T) -> Result<()> {
    ensure!(set.insert(v), "duplicate entry");
    Ok(())
}
fn check_tree(root: &Path) -> Result<()> {
    let mut todo = vec![root.to_owned()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(d)? {
            let e = e?;
            let ty = e.file_type()?;
            ensure!(!ty.is_socket(), "socket in policy root");
            if ty.is_dir() {
                todo.push(e.path())
            }
        }
    }
    Ok(())
}
impl Policy {
    fn expand(&mut self, file: &Path, seen: &mut BTreeSet<PathBuf>) -> Result<()> {
        ensure!(seen.len() < 64, "too many includes");
        unique(seen, file.into()).context("duplicate or cyclic include")?;
        let raw = fs::read_to_string(file)?;
        let mut src = raw.as_str();
        let form = parse(&mut src, 0)?;
        trim(&mut src);
        ensure!(src.is_empty(), "trailing policy");
        let ("policy", [Text(name), fields @ ..]) = form.parts()? else {
            bail!("expected policy")
        };
        if seen.len() == 1 {
            self.name = name.clone()
        }
        let mut keys = BTreeSet::new();
        for field in fields {
            let (key, values) = field.parts()?;
            if key != "include" {
                unique(&mut keys, key)?
            }
            match (key, values) {
                ("include", [Text(s)]) => {
                    ensure!(
                        s.split('/').all(|p| !matches!(p, "" | "." | "..")),
                        "include traversal"
                    );
                    let f = file.parent().context("no parent")?.join(s);
                    ensure!(f.canonicalize()? == f, "include symlink");
                    self.expand(&f, seen)?
                }
                ("read" | "write", vs) => {
                    for v in vs {
                        let s = v.string()?;
                        let p = Path::new(s);
                        let path = if key == "write" && !p.try_exists()? {
                            ensure!(
                                p.is_absolute()
                                    && p.parent().is_some_and(
                                        |d| d.canonicalize().ok().as_deref() == Some(d)
                                    )
                                    && p.symlink_metadata().is_err(),
                                "invalid new write root"
                            );
                            p.into()
                        } else {
                            canonical(s)?
                        };
                        if key == "read" {
                            self.read.push(path)
                        } else {
                            self.write.push(path)
                        }
                    }
                }
                ("network", [Symbol(n)]) if n == "deny" => {}
                ("tools", vs) => {
                    for v in vs {
                        let Symbol(t) = v else { bail!("tool name") };
                        ensure!(crate::tools::fields(t).is_some(), "unknown tool {t}");
                        unique(&mut self.tools, t.clone())?
                    }
                }
                ("imports", vs) => {
                    for v in vs {
                        unique(&mut self.imports, v.string()?.into())?
                    }
                }
                ("env", vs) => {
                    for v in vs {
                        let List(pair) = v else { bail!("env pair") };
                        let [Text(k), Text(value)] = pair.as_slice() else {
                            bail!("env pair")
                        };
                        ensure!(
                            k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                && self.env.insert(k.clone(), value.clone()).is_none(),
                            "invalid/duplicate env"
                        )
                    }
                }
                ("limits", vs) => {
                    for v in vs {
                        let (k, [Text(s) | Symbol(s)]) = v.parts()? else {
                            bail!("limit")
                        };
                        ensure!(
                            matches!(
                                k,
                                "memory"
                                    | "disk"
                                    | "pids"
                                    | "cmd-timeout"
                                    | "run-timeout"
                                    | "max-refusals"
                            ),
                            "unknown limit"
                        );
                        let (raw, mul) = if matches!(k, "memory" | "disk") && s.ends_with('G') {
                            (&s[..s.len() - 1], 1 << 30)
                        } else {
                            (s.as_str(), 1)
                        };
                        let n = raw
                            .parse::<u64>()?
                            .checked_mul(mul)
                            .context("limit overflow")?;
                        ensure!(
                            n > 0
                                && n <= i64::MAX as u64
                                && self.limits.insert(k.into(), n).is_none(),
                            "invalid/duplicate limit"
                        )
                    }
                }
                ("pins", vs) => {
                    for v in vs {
                        let List(pair) = v else { bail!("pin") };
                        let [Text(s), Text(h)] = pair.as_slice() else {
                            bail!("pin")
                        };
                        let p = canonical(s)?;
                        ensure!(
                            digest(&p)? == *h && self.pins.insert(p, h.clone()).is_none(),
                            "pin mismatch/duplicate"
                        )
                    }
                }
                ("exec", vs) => {
                    for v in vs {
                        let ("program", [Text(s), sha, argv]) = v.parts()? else {
                            bail!("bad program")
                        };
                        let ("sha256", [Text(hash)]) = sha.parts()? else {
                            bail!("sha256 required")
                        };
                        let ("argv", [seq]) = argv.parts()? else {
                            bail!("argv required")
                        };
                        let ("seq", spec) = seq.parts()? else {
                            bail!("expected seq")
                        };
                        let path = canonical(s)?;
                        let name = path
                            .file_name()
                            .and_then(|p| p.to_str())
                            .context("program name")?
                            .to_owned();
                        use std::io::Read;
                        let mut magic = [0; 4];
                        fs::File::open(&path)?.read_exact(&mut magic)?;
                        ensure!(&magic == b"\x7fELF", "expected native executable");
                        let args = spec.iter().map(argument).collect::<Result<Vec<_>>>()?;
                        ensure!(digest(&path)? == *hash, "hash mismatch for {s}");
                        ensure!(
                            self.programs
                                .insert(
                                    name,
                                    Program {
                                        path,
                                        hash: hash.clone(),
                                        args
                                    }
                                )
                                .is_none(),
                            "duplicate program"
                        )
                    }
                }
                _ => bail!("unknown or malformed field {key}"),
            }
        }
        Ok(())
    }
    pub fn load(file: &Path, out: &Path, home: &Path) -> Result<Self> {
        let mut p = Self::default();
        let mut seen = BTreeSet::new();
        p.expand(&file.canonicalize()?, &mut seen)?;
        ensure!(
            p.limits.len() == 6 && !p.write.is_empty(),
            "require six limits and workspace"
        );
        let roots: Vec<_> = p.read.iter().chain(&p.write).collect();
        let out = out.canonicalize()?;
        ensure!(out.is_dir(), "output must be a directory");
        for (k, v) in &p.env {
            if matches!(k.as_str(), "LEAN_PATH" | "LEAN_SYSROOT" | "PATH") {
                for path in std::env::split_paths(v) {
                    ensure!(
                        path.is_absolute()
                            && !path.components().any(|c| matches!(c, Component::ParentDir))
                            && !p.write.iter().any(|d| path.starts_with(d)),
                        "search path must be immutable"
                    );
                }
            }
        }
        let mut names = BTreeSet::new();
        for path in p.pins.keys() {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .context("pin filename")?;
            ensure!(
                matches!(
                    name,
                    "lakefile.toml" | "lake-manifest.json" | "lean-toolchain"
                ) && names.insert(name),
                "unknown or duplicate pin"
            );
        }
        if p.tools.contains("lean_edit") {
            ensure!(
                p.tools.contains("apply_patch") && p.tools.contains("lean_check"),
                "lean_edit requires apply_patch and lean_check"
            );
        }
        if p.tools.contains("lean_check") || p.tools.contains("lake_build") {
            ensure!(p.programs.contains_key("lean"), "missing lean program");
        }
        if p.tools.contains("lake_build") {
            ensure!(
                p.programs.contains_key("lake") && names.len() == 3,
                "lake requires three pinned project files and a program"
            );
        }
        for (i, d) in roots.iter().enumerate() {
            ensure!(
                !home.starts_with(d)
                    && !["/proc", "/sys", "/dev", "/etc", "/run", "/restricted"]
                        .iter()
                        .map(PathBuf::from)
                        .chain([home.join(".codex"), home.join(".ssh")])
                        .any(|x| d.starts_with(&x) || x.starts_with(d)),
                "protected root {}",
                d.display()
            );
            ensure!(
                !roots[..i].contains(d)
                    || (i >= p.read.len()
                        && p.read.contains(d)
                        && !p.write[..i - p.read.len()].contains(d)),
                "duplicate root"
            );
            ensure!(
                !out.starts_with(d) && !d.starts_with(&out),
                "output overlaps workspace"
            );
            if d.exists() {
                check_tree(d)?
            }
        }
        for path in seen
            .iter()
            .chain(p.programs.values().map(|v| &v.path))
            .chain(p.pins.keys())
        {
            ensure!(
                !p.write.iter().any(|d| path.starts_with(d)),
                "trusted input in write root"
            );
        }
        for d in &p.write {
            if !d.exists() {
                ensure!(
                    !p.read.iter().any(|r| d.starts_with(r)),
                    "cannot create a read-only root"
                );
                fs::create_dir(d)?
            }
        }
        Ok(p)
    }
    pub fn resolve(&self, cwd: &Path, s: &str, write: bool) -> Result<PathBuf> {
        ensure!(!s.is_empty() && !s.contains('\0'), "invalid path");
        let path = cwd.join(s);
        ensure!(
            !path.components().any(|c| matches!(c, Component::ParentDir)),
            "parent traversal"
        );
        ensure!(
            self.write.iter().any(|r| path.starts_with(r))
                || (!write && self.read.iter().any(|r| path.starts_with(r))),
            "path outside {} roots: {s}",
            if write { "write" } else { "read" }
        );
        ensure!(
            !write || !self.read.iter().any(|r| path.starts_with(r)),
            "read-only overlap"
        );
        if write && !path.try_exists()? {
            ensure!(
                path.symlink_metadata().is_err()
                    && path
                        .parent()
                        .is_some_and(|p| p.canonicalize().ok().as_deref() == Some(p)),
                "invalid new path"
            )
        } else {
            ensure!(path.canonicalize()? == path, "symlink denied")
        }
        Ok(path)
    }
}

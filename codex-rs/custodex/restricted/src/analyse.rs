// Based on codex-rs/shell-command/src/bash.rs. Validate every node (including
// punctuation), then consume the entire source with a smaller literal grammar.
use crate::policy::{Arg, Policy, Program};
use anyhow::{Context, Result, bail, ensure};
use std::path::{Path, PathBuf};

pub struct AnalysedCommand<'a> {
    program: &'a Program,
    args: Vec<String>,
    input: Option<PathBuf>,
    output: Option<(PathBuf, bool)>,
    merge: bool,
}
impl<'a> AnalysedCommand<'a> {
    pub fn program(&self) -> &Program {
        self.program
    }
    pub fn args(&self) -> &[String] {
        &self.args
    }
    pub fn input(&self) -> Option<&Path> {
        self.input.as_deref()
    }
    pub fn output(&self) -> Option<&(PathBuf, bool)> {
        self.output.as_ref()
    }
    pub fn merge(&self) -> bool {
        self.merge
    }
}
pub fn allowed(kind: &str) -> bool {
    matches!(
        kind,
        "program"
            | "list"
            | "pipeline"
            | "command"
            | "command_name"
            | "word"
            | "number"
            | "string"
            | "string_content"
            | "raw_string"
            | "redirected_statement"
            | "file_redirect"
            | "file_descriptor"
            | "&&"
            | "||"
            | "|"
            | "<"
            | ">"
            | ">>"
            | ">&"
            | "\""
            | "'"
    )
}
pub struct Segment {
    pub condition: String,
    pub pipeline: Vec<Vec<String>>,
}
pub fn parse(src: &str) -> Result<Vec<Segment>> {
    ensure!(
        src.len() <= 8192
            && !src
                .chars()
                .any(|c| c.is_control() || "$`\\*?[]{}~!;()#".contains(c)),
        "nonliteral command or separator"
    );
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_bash::LANGUAGE.into())?;
    let tree = parser.parse(src, None).context("parse failed")?;
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        ensure!(
            !node.has_error() && !node.is_missing() && allowed(node.kind()),
            "invalid or denied syntax {}",
            node.kind()
        );
        pending.extend(node.children(&mut node.walk()))
    }
    let mut parts = vec![];
    let mut pipeline = vec![];
    let mut words = vec![];
    let mut condition = String::new();
    let mut s = src.trim();
    while !s.is_empty() {
        let n = if s.starts_with(['\'', '"']) {
            let end = s[1..].find(&s[..1]).context("unterminated quote")? + 2;
            ensure!(
                end == s.len() || s[end..].starts_with(' '),
                "concatenation denied"
            );
            end
        } else {
            s.find(' ').unwrap_or(s.len())
        };
        let word = &s[..n];
        if matches!(word, "|" | "&&" | "||") {
            ensure!(!words.is_empty(), "empty command");
            pipeline.push(std::mem::take(&mut words));
            if word != "|" {
                parts.push(Segment {
                    condition,
                    pipeline: std::mem::take(&mut pipeline),
                });
                condition = word.into()
            }
        } else {
            ensure!(
                matches!(word, ">" | ">>" | "<" | "2>&1") || !word.contains(['&', '|', '<', '>']),
                "operator must be separated"
            );
            words.push(word.to_owned())
        }
        s = s[n..].trim_start();
    }
    ensure!(!words.is_empty(), "empty command");
    pipeline.push(words);
    parts.push(Segment {
        condition,
        pipeline,
    });
    Ok(parts)
}
fn literal(s: &str) -> Result<&str> {
    let s = if s.starts_with(['\'', '"']) {
        ensure!(s.len() >= 2 && s.ends_with(&s[..1]), "bad quote");
        &s[1..s.len() - 1]
    } else {
        s
    };
    ensure!(!s.contains(['\'', '"']), "concatenation denied");
    Ok(s)
}
fn check_arg(p: &Policy, cwd: &Path, s: &str, a: &Arg) -> Result<String> {
    match a {
        Arg::Exact(x) => ensure!(s == x, "expected literal {x}"),
        Arg::Target => ensure!(
            s.starts_with(|c: char| c.is_ascii_alphabetic())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._".contains(c)),
            "invalid target"
        ),
        Arg::File { write, suffix } => {
            ensure!(
                !s.starts_with('-') && s.ends_with(suffix),
                "invalid path argument"
            );
            return Ok(p
                .resolve(cwd, s, *write)?
                .to_str()
                .context("unicode")?
                .into());
        }
        Arg::Optional(_) | Arg::Flag(..) => bail!("expected single argument"),
    }
    Ok(s.into())
}
// Each position retains one validated argv prefix. All remaining checks depend
// only on the unconsumed input, avoiding exponential optional backtracking.
fn match_args(p: &Policy, cwd: &Path, args: &[&str], spec: &[Arg]) -> Result<Vec<String>> {
    use std::collections::BTreeMap;
    let mut states = BTreeMap::from([(0, Vec::new())]);
    for rule in spec {
        let mut next = BTreeMap::new();
        for (i, mut prefix) in states {
            let rule = if let Arg::Optional(inner) = rule {
                next.entry(i).or_insert_with(|| prefix.clone());
                inner.as_ref()
            } else {
                rule
            };
            let Some(&s) = args.get(i) else { continue };
            let mut end = i + 1;
            if let Arg::Flag(name, value) = rule {
                if s == name {
                    let Some(raw) = args.get(end) else { continue };
                    let Ok(v) = check_arg(p, cwd, raw, value) else {
                        continue;
                    };
                    prefix.extend([name.clone(), v]);
                    end += 1;
                } else if let Some(raw) = s.strip_prefix(name).and_then(|s| s.strip_prefix('=')) {
                    let Ok(v) = check_arg(p, cwd, raw, value) else {
                        continue;
                    };
                    prefix.push(format!("{name}={v}"));
                } else {
                    continue;
                }
            } else {
                let Ok(v) = check_arg(p, cwd, s, rule) else {
                    continue;
                };
                prefix.push(v);
            }
            next.entry(end).or_insert(prefix);
        }
        ensure!(!next.is_empty(), "argument denied by policy: {rule:?}");
        states = next;
    }
    states
        .remove(&args.len())
        .context("extra or missing argument")
}
pub fn analyse<'a>(p: &'a Policy, cwd: &Path, words: &[String]) -> Result<AnalysedCommand<'a>> {
    let (name, rest) = words.split_first().context("empty")?;
    let program = p
        .programs
        .get(name)
        .with_context(|| format!("program not allowed: {name}"))?;
    let mut cmd = AnalysedCommand {
        program,
        args: vec![],
        input: None,
        output: None,
        merge: false,
    };
    let mut args = vec![];
    let mut it = rest.iter();
    while let Some(w) = it.next() {
        match w.as_str() {
            "<" | ">" | ">>" => {
                let path =
                    p.resolve(cwd, literal(it.next().context("missing path")?)?, w != "<")?;
                if w == "<" {
                    ensure!(cmd.input.replace(path).is_none(), "duplicate input")
                } else {
                    ensure!(
                        !cmd.merge && cmd.output.replace((path, w == ">>")).is_none(),
                        "ambiguous redirect"
                    )
                }
            }
            "2>&1" => {
                ensure!(!cmd.merge, "duplicate redirect");
                cmd.merge = true
            }
            _ => args.push(literal(w)?),
        }
    }
    cmd.args = match_args(p, cwd, &args, &program.args)?;
    if matches!(name.as_str(), "lean" | "lake") {
        ensure!(
            cmd.input.is_none() && cmd.output.is_none() && !cmd.merge,
            "no compiler redirection"
        );
        match name.as_str() {
            "lean" => {
                ensure!(
                    p.tools.contains("lean_check")
                        && cmd.args.len() == 1
                        && cmd.args[0].ends_with(".lean"),
                    "lean_check required"
                );
                p.resolve(cwd, &cmd.args[0], false)?;
            }
            "lake" => ensure!(
                p.tools.contains("lake_build")
                    && matches!(cmd.args.as_slice(),[s]|[s,_] if s=="build")
                    && cmd
                        .args
                        .get(1)
                        .is_none_or(|s| check_arg(p, cwd, s, &Arg::Target).is_ok()),
                "only lake build"
            ),
            _ => bail!("unexpected compiler"),
        }
    }
    Ok(cmd)
}

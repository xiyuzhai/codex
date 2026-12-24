mod analyse;
mod parser;
mod policy;
mod sandbox;
mod session;
#[path = "../../../apply-patch/src/streaming_parser.rs"]
mod streaming_parser;
mod tools;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use policy::Policy;
use serde_json::{Value, json};
use std::{fs, io::Write, path::PathBuf};

#[derive(Parser)]
#[command(disable_help_subcommand = true)]
enum Cli {
    Run {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        model: String,
        #[arg(long)]
        task: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}
fn schema(name: &str) -> Value {
    let keys = tools::fields(name).unwrap_or_default();
    let mut props = json!({});
    let mut required = vec![];
    for &k in keys {
        props[k] = json!({"type":if matches!(k,"start"|"end"){"integer"}else{"string"}});
        if !matches!(k, "start" | "end" | "target" | "workdir" | "old") {
            required.push(k)
        }
    }
    json!({"type":"function","name":name,"description":match name{
 "apply_patch"=>"Codex *** Begin Patch / *** Add File: path or *** Update File: path / @@ / *** End Patch. No moves or deletions.",
 "lean_search"=>"Recursive regex search in .lean files under path (directory or file), like rg -n. Use | for alternatives. First 200 matches or about 32 KB.",
 "lean_edit"=>"Save and immediately compile a Lean file. Supply file and text for the complete new contents (creates or overwrites). For a targeted edit also supply old, an exact unique substring to replace with text. Changes persist on errors.",
 "lean_check"=>"Compile a saved .lean file and return diagnostics and any #print output.",
 "read_file"=>"Read numbered lines of a file. Optional start and end are 1-based inclusive.",
 "list_dir"=>"List the immediate entries in a directory.",
 "grep"=>"Literal substring search within one file.",
 "exec_command"=>"Policy checked literal command. No shell or expansions.",
 _=>name},"parameters":{"type":"object","additionalProperties":false,"properties":props,"required":required}})
}
fn event(log: &mut fs::File, v: Value) -> Result<()> {
    writeln!(log, "{v}")?;
    log.flush()?;
    Ok(())
}
fn main() -> Result<()> {
    let Cli::Run {
        policy,
        model,
        task,
        out,
    } = Cli::parse();
    let home = std::env::home_dir().context("home")?;
    let p = Policy::load(&policy, &out, &home)?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut log = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out.join("events.jsonl"))?;
    use sha2::{Digest, Sha256};
    let hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&p)?));
    event(
        &mut log,
        json!({"policy_sha256":hash,"version":env!("CARGO_PKG_VERSION"),"binary_sha256":policy::digest(&std::env::current_exe()?)?,"model":model}),
    )?;
    let result = (|| -> Result<String> {
        let answer = session::run(&p, &model, &fs::read_to_string(task)?, &mut log)?;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(out.join("answer.txt"))?
            .write_all(answer.as_bytes())?;
        Ok(answer)
    })();
    event(
        &mut log,
        json!({"exit_code":if result.is_ok(){0}else{1},"error":result.as_ref().err().map(|e|format!("{e:#}"))}),
    )?;
    let answer = result?;
    println!("{answer}");
    Ok(())
}

#[cfg(test)]
mod tests;

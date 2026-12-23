mod analyse;
mod parser;
mod policy;
mod sandbox;
#[path = "../../../apply-patch/src/streaming_parser.rs"]
mod streaming_parser;
mod tools;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use policy::Policy;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    time::{Duration, Instant},
};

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
        if !matches!(k, "start" | "end" | "target" | "workdir") {
            required.push(k)
        }
    }
    json!({"type":"function","name":name,"description":match name{
 "apply_patch"=>"Codex *** Begin Patch / *** Add File: path or *** Update File: path / @@ / *** End Patch. No moves or deletions.",
 "grep"=>"Literal substring search within one file.",
 "exec_command"=>"Policy checked literal command. No shell or expansions.",
 _=>name},"parameters":{"type":"object","additionalProperties":false,"properties":props,"required":required}})
}
fn event(log: &mut fs::File, v: Value) -> Result<()> {
    writeln!(log, "{v}")?;
    log.flush()?;
    Ok(())
}
fn run(p: &Policy, model: &str, task: &str, log: &mut fs::File) -> Result<String> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(p.limits["run-timeout"]))
        .context("run timeout range")?;
    let libs = sandbox::dependencies(p)?;
    event(log, json!({"libraries":libs}))?;
    let ssh = std::env::home_dir().context("home")?.join(".ssh");
    sandbox::resources(p)?;
    ensure!(
        sandbox::invoke(p, &libs, "@probe", &json!({"ssh":ssh}), deadline)? == "isolated",
        "probe failed"
    );
    let token = std::env::var("OPENAI_API_KEY").context("OPENAI_API_KEY required")?;
    conversation(
        p,
        model,
        task,
        log,
        deadline,
        |remaining, body| {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .timeout_global(Some(remaining))
                .build()
                .into();
            let reply: Value = agent
                .post("https://api.openai.com/v1/responses")
                .header("Authorization", format!("Bearer {token}"))
                .send_json(body)?
                .body_mut()
                .read_json()?;
            Ok(reply)
        },
        |name, args| sandbox::invoke(p, &libs, name, args, deadline),
    )
}

fn conversation(
    p: &Policy,
    model: &str,
    task: &str,
    log: &mut fs::File,
    deadline: Instant,
    mut respond: impl FnMut(Duration, Value) -> Result<Value>,
    mut call: impl FnMut(&str, &Value) -> Result<String>,
) -> Result<String> {
    let tools = p.tools.iter().map(|t| schema(t)).collect::<Vec<_>>();
    let mut input = vec![json!({"role":"user","content":task})];
    let mut refused = 0;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("run timeout")?;
        let reply = respond(
            remaining,
            json!({
                "model": model, "store": false, "input": input, "tools": tools,
                "parallel_tool_calls": false, "include":["reasoning.encrypted_content"],
                "instructions":format!("Work through the task using the provided tools and compiler feedback. Read roots {:?}. Writable roots {:?}. Default directory {:?}.",p.read,p.write,p.write[0])
            }),
        )?;
        event(log, json!({"response":reply}))?;
        ensure!(reply["status"] == "completed", "incomplete response");
        let mut called = false;
        let mut answer = String::new();
        for item in reply["output"].as_array().context("no output")? {
            input.push(item.clone());
            if item["type"] == "message" {
                for part in item["content"].as_array().context("content")? {
                    if let Some(s) = part["text"].as_str() {
                        answer.push_str(s)
                    }
                }
            }
            if item["type"] != "function_call" {
                continue;
            }
            called = true;
            let name = item["name"].as_str().context("tool name")?;
            let result = (|| -> Result<String> {
                let args: Value =
                    serde_json::from_str(item["arguments"].as_str().context("args")?)?;
                tools::validate(p, name, &args)?;
                call(name, &args)
            })();
            let denied = result.is_err();
            let output = result.unwrap_or_else(|e| format!("Denied: {e:#}"));
            event(log, json!({"call":item,"denied":denied,"output":output}))?;
            if denied {
                refused += 1;
                ensure!(
                    refused <= p.limits["max-refusals"],
                    "refusal limit exceeded"
                )
            }
            input.push(
                json!({"type":"function_call_output","call_id":item["call_id"],"output":output}),
            );
        }
        if !called {
            ensure!(!answer.is_empty(), "missing final response");
            return Ok(answer);
        }
    }
}
fn main() -> Result<()> {
    if std::env::current_exe()? == std::path::Path::new("/restricted/worker") {
        return sandbox::worker();
    }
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
        let answer = run(&p, &model, &fs::read_to_string(task)?, &mut log)?;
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

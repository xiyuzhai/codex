use super::*;
use anyhow::bail;
use std::io::{BufRead, BufReader};

// Explicit isolation deliberately omits local environments. Describe the
// policy workspace without granting the server a local executor or loading
// workspace config, hooks, or project instructions.
fn environment_context(root: &std::path::Path) -> Result<String> {
    let cwd = root
        .to_str()
        .context("workspace path must be UTF-8")?
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let date = chrono::Local::now().date_naive();
    let zone = iana_time_zone::get_timezone().context("local time zone")?;
    Ok(format!(
        r#"<environment_context>
  <cwd>{cwd}</cwd>
  <shell>bash</shell>
  <current_date>{date}</current_date>
  <timezone>{zone}</timezone>
  <filesystem><workspace_roots><root>{cwd}</root></workspace_roots><permission_profile type="disabled"><file_system type="unrestricted" /></permission_profile></filesystem>
</environment_context>"#
    ))
}

pub fn run(p: &Policy, model: &str, task: &str, log: &mut fs::File) -> Result<String> {
    let home = tempfile::tempdir_in("/tmp")?;
    let server = std::env::current_exe()?.with_file_name("codex-app-server");
    for exe in [&server, &std::env::current_exe()?] {
        let real = exe
            .canonicalize()
            .context("install fork codex-app-server beside runner")?;
        ensure!(
            !p.write.iter().any(|root| real.starts_with(root)),
            "runner or server in writable root"
        );
    }
    let hash = policy::digest(&server).context("install fork codex-app-server beside runner")?;
    event(log, json!({"app_server_sha256":hash,"mode":"static-only"}))?;
    let auth = std::env::home_dir()
        .context("home")?
        .join(".codex/auth.json");
    std::os::unix::fs::symlink(auth, home.path().join("auth.json"))?;
    let mut child = sandbox::server(&server, home.path())?;
    let result = (|| {
        let mut stdin = child.stdin.take().context("stdin")?;
        let mut send = |v: Value| -> Result<()> {
            writeln!(stdin, "{v}")?;
            stdin.flush()?;
            Ok(())
        };
        send(
            json!({"id":1,"method":"initialize","params":{"clientInfo":{"name":"codex_exec","title":"codex-restricted","version":env!("CARGO_PKG_VERSION")},"capabilities":{"experimentalApi":true}}}),
        )?;
        let mut answer = String::new();
        let mut refused = 0;
        let mut access = Value::Null;
        let mut thread = String::new();
        for line in BufReader::new(child.stdout.take().context("stdout")?).lines() {
            let msg: Value = serde_json::from_str(&line?)?;
            if !msg["error"].is_null() {
                bail!("server error: {}", msg["error"])
            }
            let params = &msg["params"];
            let method = msg["method"].as_str().unwrap_or("");
            match (method, msg["id"].as_u64()) {
                ("", Some(1)) => {
                    send(json!({"method":"initialized"}))?;
                    send(json!({"id":4,"method":"model/list","params":{"includeHidden":true}}))?;
                }
                ("", Some(4)) => {
                    // The server populates its private catalog on model/list.
                    // Match the literal template used by the stock model provider.
                    let catalog: Value =
                        serde_json::from_slice(&fs::read(home.path().join("models_cache.json"))?)?;
                    let entry = catalog["models"]
                        .as_array()
                        .context("model catalog")?
                        .iter()
                        .find(|m| m["slug"] == model)
                        .context("requested model absent from catalog")?;
                    if entry["available_access_programs"]["cyber"]
                        .as_array()
                        .is_some_and(|programs| programs.iter().any(|v| v == "standard"))
                    {
                        access = json!("standard");
                    }
                    let base = entry["model_messages"]["instructions_template"]
                        .as_str()
                        .or_else(|| entry["base_instructions"].as_str())
                        .filter(|s| !s.trim().is_empty())
                        .context("missing model instructions")?;
                    event(
                        log,
                        json!({"base_instructions_bytes":base.len(),"source":"server model catalog","effort_default":entry["default_reasoning_level"],"summary_default":entry["default_reasoning_summary"],"verbosity_default":entry["default_verbosity"],"cyber_access_program":access}),
                    )?;
                    let specs=p.tools.iter().map(|name|{
                        let s=schema(name);
                        json!({"type":"function","name":format!("restricted_{name}"),"description":s["description"],"inputSchema":s["parameters"]})
                    }).collect::<Vec<_>>();
                    send(json!({"id":2,"method":"thread/start","params":{
                        "model":model,"threadSource":"user","ephemeral":true,"environments":[],"isolatedDynamicTools":true,
                        "approvalPolicy":"never","dynamicTools":specs,
                        "baseInstructions":base,
                        "developerInstructions":format!("<permissions instructions>\nFilesystem sandboxing is disabled. Approval policy is currently never. Only the supplied restricted tools are available. Paths are relative to the workspace. Write roots {:?}. Read roots {:?}. Allowed programs {:?}.\n</permissions instructions>",p.write,p.read,p.programs.keys())
                    }}))?;
                }
                ("", Some(2)) => {
                    let r = &msg["result"];
                    ensure!(
                        r["isolatedDynamicTools"] == true && r["model"] == model,
                        "server did not confirm dynamic-only tools and requested model"
                    );
                    thread = r["thread"]["id"].as_str().context("thread")?.into();
                    event(
                        log,
                        json!({"thread":thread,"isolatedDynamicTools":true,"model":model}),
                    )?;
                    let context = environment_context(&p.write[0])?;
                    send(json!({"id":5,"method":"thread/inject_items","params":{
                        "threadId":thread,"items":[{"type":"message","role":"user",
                        "content":[{"type":"input_text","text":context}]}]
                    }}))?;
                }
                ("", Some(5)) => {
                    send(
                        json!({"id":3,"method":"turn/start","params":{"threadId":thread,"turnTrigger":"exec","cyberAccessProgram":access,"input":[{"type":"text","text":task}]}}),
                    )?;
                }
                ("item/tool/call", _) => {
                    ensure!(
                        !thread.is_empty()
                            && params["threadId"] == thread
                            && params["namespace"].is_null(),
                        "unexpected tool origin"
                    );
                    let result = call(p, params, log, &mut refused)?;
                    send(json!({"id":msg["id"],"result":result}))?;
                }
                ("item/completed", _) if params["item"]["type"] == "agentMessage" => {
                    answer = params["item"]["text"].as_str().context("message")?.into();
                    event(log, json!({"message":answer}))?;
                }
                ("thread/tokenUsage/updated", _) => {
                    event(log, json!({"usage":params["tokenUsage"]["total"]}))?
                }
                ("turn/completed", _) => {
                    ensure!(
                        !thread.is_empty()
                            && params["threadId"] == thread
                            && params["turn"]["status"] == "completed"
                            && !answer.is_empty(),
                        "turn failed: {}",
                        params["turn"]["error"]
                    );
                    return Ok(answer);
                }
                ("error", _) => event(log, params.clone())?,
                _ if !method.is_empty() && !msg["id"].is_null() => {
                    bail!("unexpected server request {method}")
                }
                _ => (),
            }
        }
        bail!("app server disconnected")
    })();
    let _ = child.kill();
    child.wait()?;
    result
}

pub fn call(p: &Policy, params: &Value, log: &mut fs::File, refused: &mut u64) -> Result<Value> {
    let result = params["tool"]
        .as_str()
        .and_then(|s| s.strip_prefix("restricted_"))
        .context("unknown tool")
        .and_then(|name| tools::dispatch(p, name, &params["arguments"]));
    let denied = result.is_err();
    let output = result.unwrap_or_else(|e| format!("Denied: {e:#}"));
    event(log, json!({"call":params,"denied":denied,"output":output}))?;
    if denied {
        *refused += 1;
        ensure!(
            *refused <= p.limits["max-refusals"],
            "refusal limit exceeded"
        )
    }
    Ok(json!({"success":!denied,"contentItems":[{"type":"inputText","text":output}]}))
}

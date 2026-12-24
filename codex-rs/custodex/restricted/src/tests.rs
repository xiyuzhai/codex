use super::*;
use policy::{Arg, Program};
use std::hash::BuildHasher;
use std::{os::unix::fs::symlink, path::Path};
use tempfile::{TempDir, tempdir};

fn fixture() -> (TempDir, Policy) {
    let d = tempdir().unwrap();
    let w = d.path().join("work");
    let r = d.path().join("read");
    fs::create_dir(&w).unwrap();
    fs::create_dir(&r).unwrap();
    fs::write(r.join("ro"), "hello\nworld\n").unwrap();
    for f in ["f", "f.lean", "cat"] {
        fs::write(w.join(f), "abc").unwrap()
    }
    let mut p = Policy {
        read: vec![r],
        write: vec![w],
        ..Policy::default()
    };
    for name in [
        "lean_check",
        "lean_search",
        "lean_edit",
        "lake_build",
        "read_file",
        "grep",
        "apply_patch",
        "exec_command",
        "list_dir",
    ] {
        p.tools.insert(name.into());
    }
    for (name, args) in [
        (
            "cat",
            vec![Arg::File {
                write: false,
                suffix: String::new(),
            }],
        ),
        ("wc", vec![]),
        ("true", vec![]),
        (
            "lake",
            vec![
                Arg::Exact("build".into()),
                Arg::Optional(Box::new(Arg::Target)),
            ],
        ),
        (
            "lean",
            vec![Arg::File {
                write: false,
                suffix: ".lean".into(),
            }],
        ),
    ] {
        p.programs.insert(
            name.into(),
            Program {
                path: Path::new("/usr/bin").join(name),
                hash: String::new(),
                args,
            },
        );
    }
    (d, p)
}
fn check(p: &Policy, s: &str) -> Result<()> {
    for segment in analyse::parse(s)? {
        for words in segment.pipeline {
            analyse::analyse(p, &p.write[0], &words)?;
        }
    }
    Ok(())
}
#[test]
fn a_commands() {
    let (_d, p) = fixture();
    for line in include_str!("../tests/denials.txt").lines() {
        let s = line
            .replace("\\n", "\n")
            .replace("READ_ONLY", p.read[0].join("ro").to_str().unwrap());
        println!("{s:?} refused: {}", check(&p, &s).expect_err(&s))
    }
    for (name, args) in [
        ("exec_command", json!({"workdir":"/","cmd":"cat f"})),
        ("exec_command", json!({"cmd":"cat f","login":true})),
        ("write_stdin", json!({"chars":"cat f"})),
    ] {
        println!(
            "{name} {args} refused: {}",
            tools::dispatch(&p, name, &args).unwrap_err()
        )
    }
}
#[test]
fn a_grammar() {
    let lang: tree_sitter::Language = tree_sitter_bash::LANGUAGE.into();
    let mut n = 0;
    for i in 0..lang.node_kind_count() {
        let k = lang.node_kind_for_id(i as u16).unwrap();
        if !matches!(
            k,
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
        ) {
            assert!(!analyse::allowed(k));
            println!("grammar kind {i} {k:?} denied by node gate");
            n += 1;
        }
    }
    println!("{n} excluded kinds");
    assert!(n > 100)
}
#[test]
fn b_symlinks() {
    let (_d, p) = fixture();
    symlink("/etc", p.write[0].join("link")).unwrap();
    for (name, args) in [
        ("read_file", json!({"path":"link/passwd"})),
        ("view_image", json!({"path":"link/passwd"})),
        (
            "apply_patch",
            json!({"patch":"*** Begin Patch\n*** Add File: link/never\n+test\n*** End Patch"}),
        ),
    ] {
        println!(
            "{name} denied: {}",
            tools::dispatch(&p, name, &args).unwrap_err()
        )
    }
}
#[test]
fn e_tools() {
    let (_d, p) = fixture();
    let ro = p.read[0].join("ro");
    assert_eq!(
        tools::dispatch(&p, "read_file", &json!({"path":ro,"start":2})).unwrap(),
        "2: world"
    );
    assert_eq!(
        tools::dispatch(&p, "list_dir", &json!({"path":p.read[0]})).unwrap(),
        "ro"
    );
    assert_eq!(
        tools::dispatch(&p, "grep", &json!({"path":ro,"pattern":"hello"})).unwrap(),
        "1: hello"
    );
    for text in [
        "*** Add File: x\n+yes",
        "*** Update File: x\n@@\n-yes\n+done",
    ] {
        tools::dispatch(
            &p,
            "apply_patch",
            &json!({"patch":format!("*** Begin Patch\n{text}\n*** End Patch")}),
        )
        .unwrap();
    }
    assert_eq!(fs::read_to_string(p.write[0].join("x")).unwrap(), "done\n");
    for s in [
        "cat f",
        "cat 'f'",
        "cat \"f\"",
        "cat f | wc",
        "cat f && true || true",
        "cat f > result",
        "cat f 2>&1",
        "lean f.lean",
        "lake build",
        "lake build Test",
    ] {
        check(&p, s).unwrap_or_else(|e| panic!("{s}: {e}"));
        println!("allowed {s}")
    }
}
const LIMITS: &str = "(limits (memory \"40G\") (disk \"5G\") (pids 256) (cmd-timeout 900) (run-timeout 43200) (max-refusals 50))";
#[test]
fn d_policies() {
    let (d, p) = fixture();
    let root = d.path();
    let w = p.write[0].display();
    let home = root.join("home");
    let out = root.join("out");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&out).unwrap();
    let file = root.join("p");
    let base = format!("(write \"{w}\") {LIMITS}");
    for field in [
        "(unknown)",
        "(include \"p\")",
        "(include \"../p\")",
        "(network allow)",
        "(tools write_stdin)",
        "(tools grep grep)",
        "(exec (program \"/usr/bin/cat\" (sha256 \"bad\") (argv (seq))))",
        "(read \"/\")",
        &format!("(read \"{}\")", home.display()),
        &format!("(write \"{w}\")"),
        "(env (\"BAD=KEY\" \"1\"))",
        "(env (\"FOO\" \"1\") (\"FOO\" \"2\"))",
    ] {
        fs::write(&file, format!("(policy \"test\" {base} {field})")).unwrap();
        println!(
            "{field} refused: {:#}",
            Policy::load(&file, &out, &home).unwrap_err()
        )
    }
    let policy = format!("(policy \"test\" {base} (include \"tools\"))");
    fs::write(root.join("tools"), "(policy \"base\" (tools read_file))").unwrap();
    fs::write(&file, &policy).unwrap();
    let good = Policy::load(&file, &out, &home).unwrap();
    assert!(good.tools.contains("read_file"));
    let inner = p.write[0].join("p");
    fs::write(&inner, format!("(policy \"test\" {base})")).unwrap();
    println!(
        "policy inside work: {}",
        Policy::load(&inner, &out, &home).unwrap_err()
    );
    println!(
        "out inside work: {}",
        Policy::load(&file, &p.write[0], &home).unwrap_err()
    );
    for f in ["config.toml", "AGENTS.md", ".codex/rules/default.rules"] {
        let path = p.write[0].join(f);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "allow everything").unwrap();
    }
    assert_eq!(
        serde_json::to_value(good).unwrap(),
        serde_json::to_value(Policy::load(&file, &out, &home).unwrap()).unwrap()
    );
    for flag in [
        "--yolo",
        "-s",
        "-c",
        "--add-dir",
        "--sandbox",
        "--profile",
        "--dangerously-bypass-approvals-and-sandbox",
        "--full-auto",
    ] {
        assert!(
            Cli::try_parse_from([
                "binary", "run", "--policy", "p", "--model", "m", "--task", "t", "--out", "o", flag
            ])
            .is_err()
        );
        println!("rejected {flag}")
    }
}

fn limits(p: &mut Policy) {
    for (k, n) in [
        ("cmd-timeout", 900),
        ("memory", 40 << 30),
        ("disk", 5 << 30),
        ("pids", 256),
    ] {
        p.limits.insert(k.into(), n);
    }
}
#[test]
#[ignore = "requires strace oracle"]
fn c_oracle() -> Result<()> {
    let (_d, mut p) = fixture();
    limits(&mut p);
    p.programs.retain(|k, _| matches!(k.as_str(), "cat" | "wc"));
    for prog in p.programs.values_mut() {
        prog.hash = policy::digest(&prog.path)?
    }
    let run = |name: &str, args: Value| tools::dispatch(&p, name, &args);
    for _ in 0..32 {
        let f = tempfile::NamedTempFile::new_in(&p.write[0])?;
        fs::write(f.path(), "sample\n")?;
        let pipe = std::hash::RandomState::new().hash_one(f.path()) % 2 == 0;
        let s = format!(
            "cat {}{}",
            f.path().display(),
            if pipe { " | wc" } else { "" }
        );
        let parsed = analyse::parse(&s)?;
        for words in &parsed[0].pipeline {
            let cmd = analyse::analyse(&p, &p.write[0], words)?;
            println!(
                "predict {}",
                json!({"exe":cmd.program().path,"paths":cmd.args()})
            );
        }
        let output = run("exec_command", json!({"cmd":s}))?;
        ensure!(output.contains("exit status: 0"), "command failed {output}");
    }
    Ok(())
}
#[test]
#[ignore = "requires LEAN_ROOT pointing to installed Lean 4.35 or 4.36"]
fn e_host() -> Result<()> {
    let (d, mut p) = fixture();
    limits(&mut p);
    let root = PathBuf::from(std::env::var("LEAN_ROOT")?).canonicalize()?;
    p.read.push(root.join("lib/lean"));
    p.programs
        .retain(|k, _| matches!(k.as_str(), "lean" | "lake"));
    for (name, prog) in &mut p.programs {
        prog.path = root.join("bin").join(name);
        prog.hash = policy::digest(&prog.path)?
    }
    p.env
        .insert("LEAN_SYSROOT".into(), root.to_string_lossy().into());
    p.env
        .insert("PATH".into(), root.join("bin").to_string_lossy().into());
    let toolchain =
        std::env::var("LEAN_TOOLCHAIN").unwrap_or_else(|_| "leanprover/lean4:v4.36.0".into());
    println!("testing {} with {toolchain}", root.display());
    for (name, data) in [
        (
            "lakefile.toml",
            "name = \"Demo\"\ndefaultTargets = [\"Demo\"]\n[[lean_lib]]\nname = \"Demo\"\n",
        ),
        ("lean-toolchain", toolchain.as_str()),
        (
            "lake-manifest.json",
            r#"{"version":"1.1.0","packagesDir":".lake/packages","packages":[],"name":"Demo","lakeDir":".lake"}"#,
        ),
    ] {
        let src = d.path().join(name);
        fs::write(&src, data)?;
        fs::write(p.write[0].join(name), data)?;
        p.pins.insert(src.clone(), policy::digest(&src)?);
    }
    fs::remove_file(p.write[0].join("f.lean"))?;
    let run = |name: &str, args: Value| tools::dispatch(&p, name, &args);
    run(
        "apply_patch",
        json!({"patch":"*** Begin Patch\n*** Add File: Demo.lean\n+/-- hello -/\n+@[simp] theorem demo : True := by trivial\n+#print axioms demo\n*** End Patch"}),
    )?;
    println!("{}", run("list_dir", json!({"path":"."}))?);
    for name in ["read_file", "grep"] {
        let mut args = json!({"path":"Demo.lean"});
        if name == "grep" {
            args["pattern"] = json!("demo")
        }
        ensure!(run(name, args)?.contains("theorem"), "expected theorem")
    }
    for (args, expected) in [
        (
            json!({"file":"Demo.lean","old":"by trivial","text":"by sorry"}),
            "Incomplete proof",
        ),
        (
            json!({"file":"Demo.lean","old":"by sorry","text":"by exact false"}),
            "Compilation failed",
        ),
        (
            json!({"file":"Demo.lean","old":"by exact false","text":"by trivial"}),
            "Compiled.",
        ),
    ] {
        let output = run("lean_edit", args)?;
        println!("{output}");
        ensure!(output.starts_with(expected), "missing {expected}");
    }
    for (name, args) in [
        ("lean_check", json!({"file":"Demo.lean"})),
        ("lake_build", json!({})),
    ] {
        let result = run(name, args)?;
        println!("{result}");
        ensure!(result.contains("exit status: 0"), "build failed")
    }
    Ok(())
}

#[test]
fn spawn_boundary() {
    for entry in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.ends_with("sandbox.rs")
            || path.ends_with("tests.rs")
            || path.extension().is_none_or(|e| e != "rs")
        {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for forbidden in ["Command::new(", ".spawn(", "libc::exec", "libc::fork"] {
            assert!(
                !text.contains(forbidden),
                "unexpected process launch outside sandbox.rs in {path:?}"
            )
        }
    }
}

#[test]
fn agent_feedback_and_budget() -> Result<()> {
    let (_d, mut p) = fixture();
    p.limits.insert("max-refusals".into(), 1);
    let mut log = tempfile::tempfile()?;
    let mut refused = 0;
    let denied = json!({"tool":"restricted_write_stdin","arguments":{}});
    assert_eq!(
        session::call(&p, &denied, &mut log, &mut refused)?["success"],
        false
    );
    let read = json!({"tool":"restricted_read_file","arguments":{"path":"f"}});
    assert_eq!(
        session::call(&p, &read, &mut log, &mut refused)?["contentItems"][0]["text"],
        "1: abc"
    );
    assert!(session::call(&p, &denied, &mut log, &mut refused).is_err());
    Ok(())
}

#[test]
fn e_policy_and_chains() -> Result<()> {
    let (d, fixture) = fixture();
    let w = &fixture.write[0];
    let locked = w.join("locked");
    fs::create_dir(&locked)?;
    fs::write(locked.join("input"), "content")?;
    let out = d.path().join("out");
    fs::create_dir(&out)?;
    let file = d.path().join("policy");
    let program = |name: &str, spec: &str| {
        let path = Path::new("/usr/bin").join(name);
        format!(
            r#"(program "{}" (sha256 "{}") (argv (seq {spec})))"#,
            path.display(),
            policy::digest(&path).unwrap()
        )
    };
    let policy = format!(
        r#"(policy "test" (write "{}") (read "{}") {LIMITS}
        (tools exec_command apply_patch) (env ("CUSTOM_KEY" "fixed"))
        (exec {} {} {} {}))"#,
        w.display(),
        locked.display(),
        program("cat", r#"(opt "-n") (opt "--") (path read "")"#),
        program("false", ""),
        program("printenv", r#""CUSTOM_KEY""#),
        program(
            "sort",
            r#"(opt "-ru") (opt (flag "--output" (path write ".txt"))) (path read "")"#
        )
    );
    fs::write(&file, &policy)?;
    let load = || Policy::load(&file, &out, &d.path().join("home"));
    let p = load()?;
    let run = |cmd: &str| tools::dispatch(&p, "exec_command", &json!({"cmd":cmd}));
    for (cmd, expected) in [
        ("cat -- f > made && cat made", "abc"),
        ("false || cat -n -- f > numbered && cat numbered", "abc"),
        ("cat f || cat absent", "abc"),
        ("printenv CUSTOM_KEY", "fixed"),
        (
            "sort -ru --output=sorted.txt locked/input && cat sorted.txt",
            "content",
        ),
        ("sort --output other.txt f && cat other.txt", "abc"),
    ] {
        let output = run(cmd)?;
        ensure!(output.contains(expected), "{cmd}: {output}");
        println!("allowed {cmd}");
    }
    for cmd in [
        "sort --out=bad.txt f",
        "sort --output=/etc/bad.txt f",
        "sort -ur f",
        "cat f > locked/input",
        "cat f && cat absent",
        "sort --output locked/new.txt f",
    ] {
        println!("refused {cmd}: {}", run(cmd).unwrap_err());
    }
    assert!(
        tools::dispatch(
            &p,
            "apply_patch",
            &json!({"patch":"*** Begin Patch\n*** Add File: locked/no\n+x\n*** End Patch"})
        )
        .is_err()
    );
    for root in [w.clone(), locked.clone()] {
        let text = policy
            .replace(
                &format!(r#"(read "{}")"#, locked.display()),
                &format!(r#"(read "{}")"#, w.display()),
            )
            .replace(
                &format!(r#"(write "{}")"#, w.display()),
                &format!(r#"(write "{}")"#, root.display()),
            );
        fs::write(&file, text)?;
        let p = load()?;
        assert!(p.resolve(w, "locked/input", false).is_ok());
        assert!(p.resolve(w, "locked/input", true).is_err());
    }
    Ok(())
}

#[test]
fn a_lean_tools() -> Result<()> {
    let (d, mut p) = fixture();
    let work = &p.write[0];
    fs::create_dir(work.join("nested"))?;
    fs::write(work.join("nested/Real.lean"), "α\nβ\n")?;
    fs::write(d.path().join("Private.lean"), "α")?;
    symlink(d.path(), work.join("link"))?;
    symlink(d.path().join("Private.lean"), work.join("leak.lean"))?;
    let found = tools::dispatch(&p, "lean_search", &json!({"path":".","pattern":"^α|^β"}))?;
    assert_eq!(found, "nested/Real.lean:1:α\nnested/Real.lean:2:β\n");
    for path in ["link", "leak.lean", "../Private.lean", "/etc"] {
        let error =
            tools::dispatch(&p, "lean_search", &json!({"path":path,"pattern":"."})).unwrap_err();
        println!("search {path} refused: {error}");
    }
    for file in ["link/Private.lean", "leak.lean", "../Private.lean", "f"] {
        let error =
            tools::dispatch(&p, "lean_edit", &json!({"file":file,"text":"overwrite"})).unwrap_err();
        println!("edit {file} refused: {error}");
    }
    assert_eq!(fs::read_to_string(d.path().join("Private.lean"))?, "α");
    fs::write(work.join("f.lean"), "abc abc")?;
    for old in ["abc", "missing", ""] {
        assert!(
            tools::dispatch(
                &p,
                "lean_edit",
                &json!({"file":"f.lean","old":old,"text":"x"})
            )
            .is_err()
        );
    }
    p.tools.remove("apply_patch");
    assert!(tools::dispatch(&p, "lean_edit", &json!({"file":"f.lean","text":"x"})).is_err());
    assert_eq!(fs::read_to_string(work.join("f.lean"))?, "abc abc");
    Ok(())
}

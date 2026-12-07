use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_asafe");

struct Fixture {
    root: tempfile::TempDir,
    project: PathBuf,
    config: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let config = root
            .path()
            .join(if cfg!(windows) { "asafe" } else { ".asafe" });
        fs::create_dir(&project).unwrap();
        Self {
            root,
            project,
            config,
        }
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(&self.project)
            .env("HOME", self.root.path())
            .env("APPDATA", self.root.path())
            .env("XDG_CONFIG_HOME", self.root.path().join("xdg"));
        cmd
    }
    fn run(&self, args: &[&str], code: i32) -> Output {
        let out = self.command().args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }
    fn hook(&self, event: Value) -> Value {
        self.hook_with(&[], event)
    }
    fn hook_with(&self, args: &[&str], event: Value) -> Value {
        let mut child = self
            .command()
            .arg("hook")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(event.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        if out.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&out.stdout).unwrap()
        }
    }
}

#[test]
fn hooks_and_audit() {
    let f = Fixture::new();
    for (tool, input, expected) in [
        ("Bash", json!({"command":"ls"}), Value::Null),
        ("mcp__files__get", json!({"path":".env"}), json!("deny")),
        ("Bash", json!({"command":"cat .env.local"}), json!("deny")),
        ("Bash", json!({"command":"bash test.sh"}), json!("deny")),
        (
            "NotebookEdit",
            json!({"notebook_path":".claude/settings.json"}),
            json!("deny"),
        ),
        (
            "NotebookEdit",
            json!({"notebook_path":"demo.ipynb"}),
            Value::Null,
        ),
        ("Read", json!({"file_path":"~/.aws/config"}), json!("deny")),
        (
            "mcp__files__put",
            json!({"file_path":"a","command":"ls"}),
            json!("ask"),
        ),
    ] {
        let output =
            f.hook(json!({"hook_event_name":"PreToolUse","tool_name":tool,"tool_input":input}));
        assert_eq!(output["hookSpecificOutput"]["permissionDecision"], expected);
    }
    let out = f.hook(json!({"hook_event_name":"BeforeTool", "tool_name":"run_shell_command", "tool_input":{"command":"unknown"}}));
    assert_eq!(out["decision"], "deny");
    fs::write(f.config.join("rules.json"), r#"{"mode":"warn"}"#).unwrap();
    assert!(
        f.hook(json!({"tool_name":"Read","tool_input":{"file_path":".env"}}))["systemMessage"]
            .is_string()
    );
    let log = fs::read_to_string(f.config.join("audit.jsonl")).unwrap();
    let rows: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 10);
    assert_eq!(rows[9]["verdict"], "deny");
    assert_eq!(rows[9]["effective"], "allow");
    assert!(!log.contains(".env.local"));
}

#[test]
fn audit_levels_filter_policy_verdicts_in_warn_mode() {
    let f = Fixture::new();
    fs::create_dir_all(&f.config).unwrap();
    let policy = f.config.join("rules.json");
    let log = f.config.join("audit.jsonl");
    // A project cannot suppress the user's audit records.
    fs::write(
        f.project.join(".asafe.json"),
        r#"{"audit":{"level":"off"}}"#,
    )
    .unwrap();
    for (level, expected) in [
        ("off", vec![]),
        ("error", vec!["deny"]),
        ("warn", vec!["ask", "deny"]),
        ("info", vec!["allow", "ask", "deny"]),
    ] {
        let config = json!({"extends":"builtin","mode":"warn","audit":{"level":level}});
        fs::write(&policy, config.to_string()).unwrap();
        for command in ["git status", "unknown", "cat .env"] {
            f.run(&["check", command], 0);
        }
        if expected.is_empty() {
            assert!(!log.exists());
            continue;
        }
        let contents = fs::read_to_string(&log).unwrap();
        let rows: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(rows.iter().all(|row| row["effective"] == "allow"));
        let verdicts: Vec<_> = rows
            .iter()
            .map(|row| row["verdict"].as_str().unwrap())
            .collect();
        assert_eq!(verdicts, expected);
        fs::remove_file(&log).unwrap();
    }

    fs::write(&policy, r#"{"audit":{"max_bytes":1}}"#).unwrap();
    let out = f.run(&["check", "true"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("exceeding audit.max_bytes"));
}

#[test]
fn denial_guidance_uses_the_global_message_only_for_blocked_calls() {
    let f = Fixture::new();
    let read = json!({"tool_name":"Read","tool_input":{"file_path":".env"}});
    let reason = |response: Value| {
        response["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let default = reason(f.hook(read.clone()));
    assert!(default.contains("secret path"));
    assert!(default.contains("Skip this action."));

    let message = "Skip optional inputs. Stop if a required input is blocked.";
    let global = f.config.join("rules.json");
    let mut policy = json!({"extends":"builtin","on_deny_message":message});
    fs::write(&global, policy.to_string()).unwrap();
    fs::write(
        f.project.join(".asafe.json"),
        r#"{"on_deny_message":"project text"}"#,
    )
    .unwrap();
    let custom = reason(f.hook(read.clone()));
    assert!(custom.contains("secret path"));
    assert!(custom.ends_with(message));
    assert!(!custom.contains("Skip this action."));

    let unknown = json!({"tool_name":"Bash","tool_input":{"command":"unknown"}});
    assert!(!reason(f.hook(unknown.clone())).contains(message));
    assert!(reason(f.hook_with(&["--no-ask"], unknown)).ends_with(message));
    policy["mode"] = json!("warn");
    fs::write(global, policy.to_string()).unwrap();
    let warning = f.hook(read);
    assert!(!warning["systemMessage"].as_str().unwrap().contains(message));
}

#[test]
fn hooks_for_other_agents() {
    let f = Fixture::new();
    let cwd = f.project.to_str().unwrap();
    // Cursor
    let shell = |command: &str| {
        f.hook(json!({"hook_event_name":"beforeShellExecution","command":command,"cwd":cwd}))
    };
    assert_eq!(shell("ls"), json!({"permission":"allow"}));
    assert_eq!(shell("cat .env")["permission"], "deny");
    assert_eq!(shell("unknown")["permission"], "ask");
    let read = |path: &str| {
        f.hook(json!({"hook_event_name":"beforeReadFile","file_path":path,"workspace_roots":[cwd]}))
    };
    assert_eq!(read("notes.txt"), json!({"permission":"allow"}));
    assert_eq!(read(".env")["permission"], "deny");
    // Copilot CLI
    let copilot = |tool: &str, args: Value| {
        f.hook(json!({"toolName":tool,"toolArgs":args.to_string(),"cwd":cwd}))["permissionDecision"]
            .clone()
    };
    assert_eq!(copilot("bash", json!({"command":"ls"})), Value::Null);
    assert_eq!(copilot("bash", json!({"command":"cat .env"})), "deny");
    assert_eq!(copilot("bash", json!({"command":"unknown"})), "ask");
    assert_eq!(copilot("view", json!({"path":"notes.txt"})), Value::Null);
    assert_eq!(copilot("edit", json!({"path":".git/config"})), "deny");
    assert_eq!(copilot("other", json!({})), "ask");
    // Codex CLI
    let codex = |tool: &str, command: &str| {
        f.hook_with(
            &["--no-ask"],
            json!({"hook_event_name":"PreToolUse","tool_name":tool,"tool_input":{"command":command},"cwd":cwd}),
        )["hookSpecificOutput"]["permissionDecision"]
            .clone()
    };
    assert_eq!(codex("Bash", "ls"), Value::Null);
    assert_eq!(codex("Bash", "unknown"), "deny");
    let patch =
        |file: &str| format!("*** Begin Patch\n*** Update File: {file}\n@@\n-a\n+b\n*** End Patch");
    assert_eq!(codex("apply_patch", &patch("src/lib.rs")), Value::Null);
    assert_eq!(
        codex("apply_patch", &patch(".git/hooks/pre-commit")),
        "deny"
    );
    assert_eq!(codex("apply_patch", "nothing"), "deny");
}

#[test]
fn rule_precedence_and_migration() {
    let f = Fixture::new();
    let old = f.root.path().join("xdg/safe");
    fs::create_dir_all(&old).unwrap();
    let global = r#"{"rules":[{"cmd":["demo"],"action":"deny","reason":"global restriction"}]}"#;
    fs::write(old.join("rules.json"), global).unwrap();
    f.run(&["init"], 0);
    assert_eq!(
        fs::read_to_string(f.config.join("rules.json")).unwrap(),
        global
    );
    f.run(&["init"], 2);
    f.run(&["check", "demo"], 2);
    fs::write(
        f.project.join(".asafe.json"),
        r#"{"rules":[{"cmd":["demo"],"action":"allow","reason":"local override"}]}"#,
    )
    .unwrap();
    f.run(&["check", "demo"], 2);
    let mut policy: Value = serde_json::from_str(global).unwrap();
    policy["override_projects"] = json!([f.project]);
    fs::write(f.config.join("rules.json"), policy.to_string()).unwrap();
    let out = f.run(&["explain", "demo"], 0);
    assert!(String::from_utf8_lossy(&out.stderr).contains("local override"));
    fs::write(f.project.join(".safe.json"), global).unwrap();
    f.run(&["check", "demo"], 2);
    fs::write(f.config.join("rules.json"), "{").unwrap();
    f.run(&["check", "demo"], 2);
}

#[test]
fn check_operands_paths_and_flags() {
    let f = Fixture::new();
    for (command, status) in [
        ("rm file", 0),
        ("rm ../outside", 2),
        ("rm -- ../outside", 2),
        ("sort -uo output input", 3),
        ("sort --out=output input", 3),
        ("uniq -c input", 0),
        ("uniq input output", 3),
        ("uniq input -output", 3),
        ("uniq -- -in -out", 3),
        ("cat < .env", 2),
        ("cat ~/.ssh/config", 2),
        ("cat ~/.config/chromium/Profile", 2),
        ("grep --file=.env text", 2),
        ("cat $path", 3),
        ("cargo --version", 0),
        ("printf -v PATH x", 3),
        ("file --compile", 3),
        ("date --set now", 3),
        ("rg --search-zip term", 3),
        ("diff --paginate a b", 3),
        ("sha256sum input", 0),
        ("jq --rawfile x .env .", 2),
        ("tree -L 2", 0),
        ("tree -o out.txt", 3),
        ("fd -e rs -x rm", 3),
        ("shuf --out=out list", 3),
        ("sdiff -o merged a b", 3),
        ("xxd input", 0),
        ("xxd -r dump out", 3),
        ("nm --plugin=evil.so a.o", 3),
        ("mkdir -p build/out", 0),
        ("mkdir ../sibling", 3),
        ("touch .git/hooks/pre-commit", 2),
        ("command -v git", 0),
        ("git branch -a", 0),
        ("git branch new-feature", 3),
        ("git branch -D old", 3),
        ("git tag -l 'v*'", 0),
        ("git tag -a v1 -m msg", 3),
        ("git reflog expire --all", 3),
        ("git grep TODO", 0),
        ("git grep --untracked TODO", 3),
        ("git diff --no-index a ~", 3),
        ("python -V", 0),
    ] {
        f.run(&["check", "--shell", "bash", command], status);
    }
    for (shell, command, status) in [
        ("powershell", "Get-Date -Format yyyy-MM-dd", 0),
        ("powershell", "Get-Content -Path README.md -Head 5", 0),
        ("powershell", "Select-String -Path .env -Pattern KEY", 2),
        ("powershell", "Get-Process -ComputerName remote", 3),
        ("cmd", "ipconfig /all", 0),
        ("cmd", "ipconfig /release", 3),
        ("cmd", "tasklist /s remote", 3),
    ] {
        f.run(&["check", "--shell", shell, command], status);
    }
}

#[test]
fn commands_and_files_have_separate_modes() {
    let f = Fixture::new();
    fs::create_dir_all(&f.config).unwrap();
    fs::write(f.project.join(".agentignore"), "*.pem\n").unwrap();
    let set_mode = |mode: Value| {
        let policy = json!({"extends": "builtin", "mode": mode});
        fs::write(f.config.join("rules.json"), policy.to_string()).unwrap();
    };
    let stderr = |out: Output| String::from_utf8_lossy(&out.stderr).into_owned();

    // Commands warn, files strict.
    set_mode(json!({"commands": "warn"}));
    let out = f.run(&["check", "git push --force"], 0);
    assert!(stderr(out).contains("warning (warn mode, not blocked)"));
    f.run(&["check", "cat .env"], 2);
    f.run(&["check", "cat key.pem"], 2);
    let out = f.run(&["check", "sudo cat .env"], 2);
    let text = stderr(out);
    assert!(text.starts_with("asafe: `.env` is a secret path"), "{text}");
    assert!(
        text.contains("warning (warn mode, not blocked): `sudo"),
        "{text}"
    );

    // Files warn, commands strict.
    set_mode(json!({"commands": "strict", "files": "warn"}));
    let out = f.run(&["check", "cat .env"], 0);
    assert!(stderr(out).contains("warning (warn mode, not blocked): `.env` is a secret path"));
    f.run(&["check", "cat key.pem"], 0);
    f.run(&["check", "git push --force"], 2);
    f.run(&["check", "sudo cat .env"], 2);
    // Protected configuration is a command check, so it stays blocked.
    f.run(&["check", "echo x > .agentignore"], 2);
    f.run(&["check", "echo x > .claude/settings.json"], 2);
    let read = json!({"tool_name": "Read", "tool_input": {"file_path": ".env"}});
    assert!(f.hook(read.clone())["systemMessage"].is_string());
    let log = fs::read_to_string(f.config.join("audit.jsonl")).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["verdict"], "deny");
    assert_eq!(last["effective"], "allow");

    // A plain string still sets both.
    set_mode(json!("warn"));
    f.run(&["check", "cat .env"], 0);
    f.run(&["check", "git push --force"], 0);
    set_mode(json!("strict"));
    f.run(&["check", "cat .env"], 2);
    set_mode(json!({}));
    f.run(&["check", "git push --force"], 2);
    // A project file cannot change the mode.
    fs::write(f.project.join(".asafe.json"), r#"{"mode": "warn"}"#).unwrap();
    f.run(&["check", "cat .env"], 2);
    fs::remove_file(f.project.join(".asafe.json")).unwrap();

    for bad in [
        json!("loose"),
        json!({"file": "warn"}),
        json!({"files": "off"}),
    ] {
        set_mode(bad);
        let out = f.run(&["check", "ls"], 2);
        assert!(stderr(out).contains("`mode` must be"));
    }
}

#[test]
fn secret_list_is_configurable() {
    let f = Fixture::new();
    fs::create_dir_all(&f.config).unwrap();
    let write_global = |secrets: Value, trusted: bool| {
        let mut policy = json!({"extends": "builtin", "secrets": secrets});
        if trusted {
            policy["override_projects"] = json!([f.project]);
        }
        fs::write(f.config.join("rules.json"), policy.to_string()).unwrap();
    };
    // The built-in list is the default. The template `.env.example` is readable.
    f.run(&["check", "cat src/edge/router.rs"], 2);
    f.run(&["check", "cat .env.example"], 0);
    f.run(&["check", "cat .env.local"], 2);
    #[cfg(unix)]
    {
        fs::write(f.project.join(".env"), "fixture").unwrap();
        std::os::unix::fs::symlink(".env", f.project.join(".env.example")).unwrap();
        f.run(&["check", "cat .env.example"], 2);
        fs::remove_file(f.project.join(".env.example")).unwrap();
    }
    write_global(
        json!({"add": ["*.pem", ".vault-token"], "remove": ["edge"]}),
        false,
    );
    for (command, status) in [
        ("cat src/edge/router.rs", 0),
        ("cat certs/server.PEM", 2),
        ("cat ~/.vault-token", 2),
        ("cat ~/.ssh/config", 2),
        ("cat .env", 2),
    ] {
        f.run(&["check", "--shell", "bash", command], status);
    }
    let out = f.run(&["check", "cat key.pem"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("matches `*.pem`"));
    // A project can add names and drop exceptions. Only a trusted project can
    // remove names or add exceptions.
    fs::write(
        f.project.join(".asafe.json"),
        r#"{"secrets": {"add": ["*.key", "!.env"], "remove": [".env", "edge", "!.env.example"]}}"#,
    )
    .unwrap();
    f.run(&["check", "cat tls.key"], 2);
    f.run(&["check", "cat .env"], 2);
    f.run(&["check", "cat .env.example"], 2);
    f.run(&["check", "cat src/edge/router.rs"], 0);
    fs::write(
        f.project.join(".asafe.json"),
        r#"{"secrets": {"add": ["!.env.sample"]}}"#,
    )
    .unwrap();
    f.run(&["check", "cat .env.sample"], 2);
    write_global(json!({}), true);
    f.run(&["check", "cat .env.sample"], 0);
    fs::write(
        f.project.join(".asafe.json"),
        r#"{"secrets": {"remove": [".env", "edge"]}}"#,
    )
    .unwrap();
    write_global(json!({"remove": ["edge"]}), true);
    f.run(&["check", "cat .env"], 0);
    f.run(&["check", "cat src/edge/router.rs"], 0);
    // Invalid or unknown entries stop policy loading.
    fs::remove_file(f.project.join(".asafe.json")).unwrap();
    for secrets in [
        json!({"remove": ["not-a-builtin"]}),
        json!({"add": ["a/b"]}),
        json!({"add": [""]}),
        json!({"add": ["[x"]}),
        json!({"add": ["!"]}),
        json!({"extra": []}),
    ] {
        write_global(secrets, false);
        f.run(&["check", "ls"], 2);
    }
}

#[test]
fn agentignore_excludes_paths_like_gitignore() {
    let f = Fixture::new();
    fs::create_dir_all(f.project.join("src/generated")).unwrap();
    fs::create_dir_all(f.project.join("data/raw")).unwrap();
    fs::write(
        f.project.join(".agentignore"),
        "# private material\n*.pem\n!public.pem\n/notes.txt\ngenerated/\ndata/*\n!data/schema.json\n",
    )
    .unwrap();
    fs::write(f.project.join("src/.agentignore"), "!src.pem\nlocal.rs\n").unwrap();
    for (command, status) in [
        ("cat key.pem", 2),
        ("cat sub/dir/key.pem", 2),
        ("cat public.pem", 0),
        ("cat notes.txt", 2),
        ("cat src/notes.txt", 0),
        ("cat src/generated/api.rs", 2),
        ("cat data/raw/file.csv", 2),
        ("cat data/schema.json", 0),
        ("cat src/src.pem", 0),
        ("cat src/local.rs", 2),
        ("cat local.rs", 0),
        ("cat src/../key.pem", 2),
        ("echo x > out.pem", 2),
        ("cat README.md", 0),
        ("cat .agentignore", 3),
        ("echo '' > .agentignore", 2),
        ("rm .agentignore", 2),
    ] {
        f.run(&["check", "--shell", "bash", command], status);
    }
    // Running from a subdirectory still applies the parent's file.
    let out = f
        .command()
        .current_dir(f.project.join("src"))
        .args(["check", "cat ../key.pem"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("excluded by .agentignore"));
    for (tool, file, expected) in [
        ("Read", "key.pem", json!("deny")),
        ("Write", "src/generated/x.rs", json!("deny")),
        ("Edit", ".agentignore", json!("deny")),
        ("Read", "README.md", Value::Null),
    ] {
        let file = f.project.join(file);
        let out = f.hook(json!({
            "hook_event_name": "PreToolUse",
            "cwd": f.project,
            "tool_name": tool,
            "tool_input": {"file_path": file},
        }));
        assert_eq!(
            out.pointer("/hookSpecificOutput/permissionDecision")
                .cloned()
                .unwrap_or(Value::Null),
            expected,
            "{tool} {}",
            file.display()
        );
    }
}

#[test]
fn catalog_verdicts_and_ids() {
    let f = Fixture::new();
    for (shell, command, id, status) in [
        (
            "bash",
            "docker compose up",
            "catalog.shared.docker/compose/up",
            3,
        ),
        (
            "cmd",
            "docker.exe compose up",
            "catalog.shared.docker/compose/up",
            3,
        ),
        (
            "powershell",
            "get-netadapter",
            "catalog.powershell.Get-NetAdapter",
            3,
        ),
        ("bash", "arch", "bash.arch", 0),
        ("cmd", "date /t", "cmd.date.t", 0),
        ("powershell", "Get-TimeZone", "powershell.get-timezone", 0),
        ("bash", "git --version", "shared.git.version-query", 0),
        ("powershell", "Clear-Disk", "powershell.clear-disk", 2),
        ("bash", "git push --force", "shared.git.push.force", 2),
    ] {
        let out = f.run(&["explain", "--shell", shell, command], status);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(id),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let log = fs::read_to_string(f.config.join("audit.jsonl")).unwrap();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert!(
            last["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == id)
        );
    }
    f.run(&["check", "--shell", "cmd", "Get-NetAdapter"], 3);
    let unknown = f.run(&["explain", "--shell", "bash", "unknown-example-4321"], 3);
    assert!(!String::from_utf8_lossy(&unknown.stderr).contains("catalog."));
    f.run(&["check", "--shell", "powershell", "gc -Raw .env"], 2);
    f.run(&["check", "--shell", "powershell", "gc -Wait README.md"], 3);
}

#[test]
fn named_overrides_and_parameter_limits() {
    let f = Fixture::new();
    f.run(&["init"], 0);
    let project = f.project.join(".asafe.json");
    let global = f.config.join("rules.json");
    fs::write(&project, r#"{"overrides":{"catalog.shared.docker/compose/up":"allow","shared.git.version-query":"deny"}}"#).unwrap();
    f.run(&["check", "docker compose up"], 3);
    f.run(&["check", "git --version"], 2);
    fs::write(
        &global,
        json!({"extends":"builtin","override_projects":[f.project]}).to_string(),
    )
    .unwrap();
    f.run(&["check", "docker compose up"], 0);
    f.run(&["check", "docker compose down"], 3);
    f.run(&["check", "docker compose up .env"], 2);
    fs::write(&project, r#"{"overrides":{"missing.id":"ask"}}"#).unwrap();
    let out = f.run(&["check", "git status"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing.id"));

    fs::write(&project, "{}").unwrap();
    fs::write(&global, r#"{"rules":[{"shell":"powershell","cmd":["Get-Widget"],"action":"allow","allowed_parameters":["-Name"]},{"cmd":["Get-Content"],"action":"allow"}]}"#).unwrap();
    f.run(
        &["check", "--shell", "powershell", "Get-Widget -NAME label"],
        0,
    );
    f.run(
        &["check", "--shell", "powershell", "Get-Widget -Other label"],
        3,
    );
    f.run(
        &[
            "check",
            "--shell",
            "powershell",
            "Get-Content -Wait README.md",
        ],
        3,
    );
    f.run(&["check", "--shell", "bash", "git status"], 3);
    fs::write(&global, r#"{"rules":[{"id":"x","cmd":["first"],"action":"allow"},{"id":"x","cmd":["second"],"action":"deny"}]}"#).unwrap();
    assert!(String::from_utf8_lossy(&f.run(&["check", "first"], 2).stderr).contains("duplicate"));
}

#[test]
fn windows_shell_commands() {
    let f = Fixture::new();
    for (command, status) in [
        (
            r#"gC -LiteralPath '.\release notes.txt' | Select -First 1"#,
            0,
        ),
        ("Get-Location; git.exe status", 0),
        ("Get-Location > $null", 0),
        (r#"Write-Output 'ok' > 'build notes.txt' 2>&1"#, 0),
        (r#"gci | Get-Content"#, 3),
        ("Write-Output $message", 3),
        ("Get-ChildItem Env:", 3),
        ("Get-Content *.txt", 3),
        ("Get-Content 'unterminated", 3),
        ("Get-Content -LiteralPath:.env", 2),
        (r#"Get-Content "$env:USERPROFILE\.aws\credentials""#, 2),
        (r#"Write-Output 'ok' >> '.git\config'"#, 2),
        (r#"Remove-Item -LiteralPath '..\outside'"#, 2),
        ("Git.Exe push --force", 2),
        (r#"Get-Location; cmd.exe /d /c "type .env""#, 2),
    ] {
        f.run(&["check", "--shell", "pwsh", command], status);
    }
    for (command, status) in [
        (r#"DIR /b && TyPe ".\release notes.txt""#, 0),
        ("@echo off\r\nver\r\n", 0),
        ("dir /b >nul 2>&1", 0),
        (r#"echo ok > "build notes.txt" 2>&1"#, 0),
        (r#"echo ok | type README.md"#, 0),
        (r#"echo ok > "..\outside""#, 3),
        (r#"echo %MESSAGE%"#, 3),
        (r#"echo !MESSAGE!"#, 3),
        ("type *.txt", 3),
        ("call demo.cmd", 3),
        (r#"type "%USERPROFILE%\.ssh\config""#, 2),
        (r#"type allowed & type ".env""#, 2),
        (r#"echo ok > ".git\config""#, 2),
        (r#"del ..\outside"#, 2),
        ("git.exe push --force", 2),
        (r#"pwsh -NoProfile -Command "Get-Content .env""#, 2),
    ] {
        f.run(&["check", "--shell", "cmd.exe", command], status);
    }
    f.run(
        &["check", "Get-Location"],
        if cfg!(windows) { 0 } else { 3 },
    );
    f.run(&["check", "--shell", "unknown", "echo ok"], 2);
    f.run(
        &[
            "check",
            "--shell",
            "bash",
            "powershell.exe -NoProfile -Command 'gc .env'",
        ],
        2,
    );
    for args in [
        vec!["cmd.exe", "/k", "echo ready"],
        vec!["cmd.exe", "/c", "ver"],
        vec!["pwsh", "-Command", "Get-Location"],
        vec!["powershell.exe", "-EncodedCommand", "fixture"],
        vec!["powershell.exe", "-NoProfile", "-Command", "-"],
    ] {
        f.run(&args, 3);
    }
    f.run(&["powershell.exe", "-NoProfile", "-File", "example.ps1"], 2);
}

#[test]
fn windows_script_files_hooks_and_rules() {
    let f = Fixture::new();
    for (name, content, status) in [
        ("build.CMD", "@echo off\r\nDIR /b\r\n", 0),
        ("check.bat", "@echo off\r\ntype .env\r\n", 2),
        ("hello.PS1", "\u{feff}Get-Location; Write-Output 'hello'", 0),
        ("check.ps1", "Write-Output 'hello'\r\nGet-Content .env", 2),
    ] {
        fs::write(f.project.join(name), content).unwrap();
        f.run(&["--path", name], status);
    }
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(
        "Get-Content '.env'"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    fs::write(f.project.join("utf16.ps1"), bytes).unwrap();
    f.run(&["--path", "utf16.ps1"], 2);
    fs::write(f.project.join("script.txt"), "Get-Location").unwrap();
    f.run(&["--path", "--shell", "PowerShell", "script.txt"], 0);

    for (name, command, status) in [
        ("PowerShell", "Get-Location", Value::Null),
        ("PowerShell", r#"gc '.\.env'"#, json!("deny")),
        ("Cmd", "dir /b", Value::Null),
        ("Cmd", r#"DIR & TYPE .env"#, json!("deny")),
    ] {
        let event = json!({"tool_name":name, "tool_input":{"command":command}});
        assert_eq!(
            f.hook(event)["hookSpecificOutput"]["permissionDecision"],
            status
        );
    }
    let gemini = f.hook(
        json!({"hook_event_name":"BeforeTool", "tool_name":"run_shell_command",
        "tool_input":{"command":"Get-Location"}}),
    );
    assert_eq!(
        gemini["decision"],
        if cfg!(windows) {
            Value::Null
        } else {
            json!("deny")
        }
    );
    fs::write(f.project.join(".asafe.json"),
        r#"{"rules":[{"shell":"powershell","cmd":["Get-Content"],"action":"deny","reason":"project read rule"}]}"#
    ).unwrap();
    let out = f.run(&["explain", "--shell", "powershell", "TYPE README.md"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("project read rule"));
    f.run(&["check", "--shell", "cmd", "TYPE README.md"], 0);
}

#[cfg(windows)]
#[test]
fn guarded_windows_interpreters() {
    let f = Fixture::new();
    fs::write(f.project.join("release notes.txt"), "checked source\r\n").unwrap();
    for args in [
        vec![
            "cmd.exe",
            "/d",
            "/c",
            r#"type "release notes.txt" & echo done"#,
        ],
        vec![
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-Content -LiteralPath 'release notes.txt'; Write-Output done",
        ],
    ] {
        let out = f.run(&args, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .collect::<Vec<_>>(),
            ["checked source", "done"]
        );
    }
}

#[cfg(unix)]
#[test]
fn follow_links_and_execute_checked_snapshot() {
    let f = Fixture::new();
    std::os::unix::fs::symlink(f.root.path(), f.project.join("linked")).unwrap();
    std::os::unix::fs::symlink(".env", f.project.join("alias")).unwrap();
    f.run(&["check", "rm linked/new"], 2);
    f.run(&["check", "cat alias"], 2);
    f.run(&["check", "echo x > linked/new"], 3);
    fs::write(f.project.join("demo.sh"), "echo \"$0\" \"$1\"").unwrap();
    let out = f.run(&["sh", "demo.sh", "two words"], 0);
    assert_eq!(out.stdout, b"demo.sh two words\n");
    fs::write(f.project.join("demo.sh"), "sudo ls").unwrap();
    f.run(&["sh", "demo.sh"], 2);
    f.run(&["--path", "demo.sh"], 2);
}

#[cfg(any(unix, windows))]
#[test]
fn sandbox_enforces_file_access() {
    let f = Fixture::new();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let _control = std::net::TcpStream::connect(address).unwrap();
    listener.accept().unwrap();
    let scratch = f.project.join("work");
    fs::create_dir(&scratch).unwrap();
    fs::write(f.project.join(".env"), "fixture").unwrap();
    fs::write(f.root.path().join("outside"), "fixture").unwrap();
    fs::write(f.project.join("allowed"), "readable").unwrap();
    let ro = f.root.path().join("readonly");
    let rw = f.root.path().join("writable");
    fs::create_dir(&ro).unwrap();
    fs::create_dir(&rw).unwrap();
    fs::write(ro.join("data"), "data").unwrap();
    fs::create_dir(f.project.join(".ssh")).unwrap();
    fs::write(f.project.join(".ssh/key"), "fixture").unwrap();
    fs::write(f.project.join(".agentignore"), "*.pem\nprivate/\n").unwrap();
    fs::write(f.project.join("cert.pem"), "fixture").unwrap();
    fs::create_dir(f.project.join("private")).unwrap();
    fs::write(f.project.join("private/data"), "fixture").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(".env", f.project.join("linked")).unwrap();
    let probe = scratch.join(if cfg!(windows) { "probe.exe" } else { "probe" });
    fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    let out = f
        .command()
        .args(["run", "--no-net", "--ro"])
        .arg(ro)
        .arg("--rw")
        .arg(rw)
        .arg("--")
        .arg(&probe)
        .args(["--exact", "sandbox_probe", "--nocapture"])
        .env("ASAFE_TEST_PROBE", address.to_string())
        .env_remove("ASAFE_TEST_DESCENDANT")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        macos_diagnostics()
    );
    assert_eq!(fs::read(scratch.join("written")).unwrap(), b"ok");
    assert_eq!(fs::read(scratch.join("descendant")).unwrap(), b"ok");
    assert_eq!(fs::read(f.root.path().join("outside")).unwrap(), b"fixture");
}

/// Temporary diagnostics: recent Seatbelt denials and the probe's crash report.
fn macos_diagnostics() -> String {
    if !cfg!(target_os = "macos") {
        return String::new();
    }
    // The crash report and log entries are written shortly after the abort.
    std::thread::sleep(std::time::Duration::from_secs(8));
    let log = Command::new("/usr/bin/log")
        .args(["show", "--last", "2m", "--style", "compact", "--predicate"])
        .arg(r#"sender == "Sandbox" AND eventMessage CONTAINS "deny""#)
        .output()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_else(|e| e.to_string());
    let mut denials: Vec<&str> = log.lines().rev().take(80).collect();
    denials.reverse();
    let reports = PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join("Library/Logs/DiagnosticReports");
    let crash = fs::read_dir(&reports)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("probe"))
        })
        .max_by_key(|path| path.metadata().and_then(|m| m.modified()).ok())
        .map(|path| {
            let text = fs::read_to_string(&path).unwrap_or_default();
            format!(
                "{}\n{}",
                path.display(),
                text.chars().take(5000).collect::<String>()
            )
        })
        .unwrap_or_else(|| format!("no probe report in {}", reports.display()));
    format!(
        "--- sandbox denials ---\n{}\n--- crash report ---\n{crash}",
        denials.join("\n")
    )
}

#[test]
fn sandbox_probe() {
    if std::env::var_os("ASAFE_TEST_PROBE").is_none() {
        return;
    }
    let address = std::env::var("ASAFE_TEST_PROBE").unwrap().parse().unwrap();
    // The AppContainer cannot even start Winsock, and std panics when that
    // fails, so only attempt the connection when Winsock is available.
    #[cfg(windows)]
    let sockets = {
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn WSAStartup(version: u16, data: *mut u64) -> i32;
        }
        // Larger than WSADATA and pointer-aligned.
        let mut data = [0u64; 128];
        unsafe { WSAStartup(0x0202, data.as_mut_ptr()) == 0 }
    };
    #[cfg(not(windows))]
    let sockets = true;
    assert!(
        !sockets
            || std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(1))
                .is_err()
    );
    assert_eq!(fs::read("allowed").unwrap(), b"readable");
    assert_eq!(fs::read("../readonly/data").unwrap(), b"data");
    assert!(fs::write("../readonly/data", "oops").is_err());
    fs::write("../writable/new", "ok").unwrap();
    #[cfg(unix)]
    assert!(fs::read("linked").is_err());
    for path in [
        ".env",
        ".ssh/key",
        "../outside",
        ".agentignore",
        "cert.pem",
        "private/data",
    ] {
        assert_eq!(
            fs::read(path).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
            "{path}"
        );
    }
    assert!(fs::write("../outside", "oops").is_err());
    fs::write("work/written", "ok").unwrap();
    #[cfg(target_os = "linux")]
    for domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            assert_eq!(unsafe { libc::socket(domain, kind, 0) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::{Foundation::CloseHandle, Security::*, System::Threading::*};
        let mut token = std::ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
            0
        );
        let (mut yes, mut bytes) = (0u32, 0u32);
        assert_ne!(
            GetTokenInformation(
                token,
                TokenIsAppContainer,
                (&mut yes as *mut u32).cast(),
                4,
                &mut bytes
            ),
            0
        );
        assert_ne!(yes, 0);
        CloseHandle(token);
        use windows_sys::Win32::System::JobObjects::*;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        assert_ne!(
            QueryInformationJobObject(
                std::ptr::null_mut(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_mut(&mut limits).cast(),
                size_of_val(&limits) as u32,
                std::ptr::null_mut(),
            ),
            0
        );
        assert_ne!(
            limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            0
        );
    }
    // Repeat the same read, write and socket checks after another exec.
    if std::env::var_os("ASAFE_TEST_DESCENDANT").is_some() {
        fs::write("work/descendant", "ok").unwrap();
    } else {
        let child = PathBuf::from("work").join(format!("probe{}", std::env::consts::EXE_SUFFIX));
        let spawn = |program: &std::path::Path| {
            let mut command = Command::new(program);
            command
                .args(["--exact", "sandbox_probe", "--nocapture"])
                .env("ASAFE_TEST_DESCENDANT", "1");
            command
        };
        let status = spawn(&child).status().unwrap_or_else(|error| {
            // Temporary diagnostics: which kind of child can this sandbox start?
            let absolute = std::env::current_dir().map(|dir| dir.join(&child));
            let shell = std::env::var("ComSpec").unwrap_or_else(|_| "/bin/sh".into());
            let flag = if cfg!(windows) { "/c" } else { "-c" };
            panic!(
                "spawn failed: {error:?}\ncwd: {:?}\nabsolute path: {:?}\nfrom work dir: {:?}\nnull stdio: {:?}\nsystem shell: {:?}",
                std::env::current_dir(),
                absolute.as_ref().map(|path| spawn(path).status()),
                absolute.as_ref().map(|path| spawn(path).current_dir("work").status()),
                spawn(&child)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
                Command::new(shell).args([flag, "exit 0"]).status(),
            )
        });
        assert!(
            status.success(),
            "sandboxed descendant exited with {status}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unix_service_socket_isolation() {
    use std::os::unix::net::{UnixListener, UnixStream};
    let f = Fixture::new();
    let scratch = f.project.join("sockets");
    fs::create_dir(&scratch).unwrap();
    let probe = f.project.join("probe");
    fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    let mut listeners = Vec::new();
    for name in ["docker.sock", "ssh-agent.sock", "bus"] {
        let path = scratch.join(name);
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(path).unwrap();
        listener.accept().unwrap();
        listeners.push(listener);
    }
    let out = f
        .command()
        .args(["run", "--"])
        .arg(probe)
        .args(["--exact", "socket_probe", "--nocapture"])
        .env("ASAFE_TEST_SOCKETS", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn socket_probe() {
    if std::env::var_os("ASAFE_TEST_SOCKETS").is_none() {
        return;
    }
    for name in ["docker.sock", "ssh-agent.sock", "bus"] {
        let err =
            std::os::unix::net::UnixStream::connect(std::path::Path::new("sockets").join(name))
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn platform_packs_allow_queries_and_block_destructive_operations() {
    let f = Fixture::new();
    for (shell, command, id, status) in [
        // Linux
        (
            "bash",
            "systemctl status nginx",
            "linux.systemctl.status",
            0,
        ),
        ("bash", "systemctl reboot", "linux.systemctl.reboot", 2),
        ("bash", "ip -br a", "linux.ip.br.a", 0),
        ("bash", "dpkg -l", "linux.dpkg.l", 0),
        ("bash", "iptables -F", "linux.iptables.flush", 2),
        ("bash", "mkfs.vfat /dev/sdb1", "linux.mkfs-vfat", 2),
        (
            "bash",
            "usermod -aG docker me",
            "linux.usermod.privileged",
            2,
        ),
        ("bash", "ldd ./a.out", "linux.ldd", 3),
        // macOS
        ("bash", "diskutil list", "macos.diskutil.list", 0),
        (
            "bash",
            "diskutil erasedisk APFS X disk2",
            "macos.diskutil.erasedisk",
            2,
        ),
        (
            "bash",
            "security find-generic-password -w",
            "macos.security.find-generic-password",
            2,
        ),
        ("bash", "csrutil disable", "macos.csrutil.disable", 2),
        (
            "bash",
            "xattr -dr com.apple.quarantine A.app",
            "macos.xattr.dr.com-apple-quarantine",
            2,
        ),
        // Windows programs, cmdlets and Command Prompt built-ins
        ("cmd", "ipconfig /ALL", "windows.ipconfig.all", 0),
        ("cmd", "tasklist /S:remote", "windows.tasklist.remote", 3),
        (
            "cmd",
            "SC.exe STOP windefend",
            "windows.sc.stop.security",
            2,
        ),
        (
            "cmd",
            "net localgroup Administrators bob /ADD",
            "windows.net.localgroup.administrators.add",
            2,
        ),
        (
            "cmd",
            "netsh wlan show profile name=Home key=clear",
            "windows.netsh.wlan.show.profile.key",
            2,
        ),
        (
            "cmd",
            "vssadmin delete shadows /all",
            "windows.vssadmin.delete.shadows",
            2,
        ),
        (
            "powershell",
            "Set-MpPreference -DisableRealtimeMonitoring 1",
            "windows.powershell.set-mppreference",
            2,
        ),
        (
            "powershell",
            "Get-NetIPAddress -AddressFamily IPv4",
            "windows.powershell.get-netipaddress",
            0,
        ),
        // Common
        ("bash", "gh pr list", "shared.gh.pr.list", 0),
        ("bash", "gh auth token", "shared.gh.auth.token", 2),
        (
            "bash",
            "docker run --privileged alpine",
            "shared.docker.run.privileged",
            2,
        ),
        (
            "bash",
            "git config core.hooksPath .hooks",
            "shared.git.config.exec",
            2,
        ),
        ("bash", "terraform destroy", "shared.terraform.destroy", 2),
        ("bash", "npm publish", "shared.npm.publish", 2),
        (
            "bash",
            "kubectl get secret db -o yaml",
            "shared.kubectl.get.secret.output",
            2,
        ),
    ] {
        let out = f.run(&["explain", "--shell", shell, command], status);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("\"id\":\"{id}\"")),
            "{command}: {stderr}"
        );
    }
    for (shell, command, status) in [
        // PowerShell resolves `sc` to Set-Content, so the program rule must not apply.
        ("powershell", "sc query service", 3),
        ("powershell", "sc.exe query service", 0),
        ("bash", "systemctl --failed stop nginx", 3),
        ("bash", "ip addr add 10.0.0.1/24 dev eth0", 3),
        ("cmd", "net user bob NewPass1", 3),
    ] {
        f.run(&["check", "--shell", shell, command], status);
    }
}

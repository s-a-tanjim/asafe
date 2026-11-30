use crate::check::{Action, Checker};
use crate::shell::Dialect;
use serde_json::{Value, json};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

/// The hook protocol of the calling agent, detected from the event shape.
#[derive(Clone, Copy, PartialEq)]
enum Agent {
    /// Claude Code and Codex CLI `PreToolUse`.
    Claude,
    Gemini,
    Cursor,
    Copilot,
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let no_ask = match args {
        [] => false,
        [flag] if flag == "--no-ask" => true,
        _ => return Err("usage: asafe hook [--no-ask]".into()),
    };
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let event: Value = serde_json::from_str(&input).map_err(|e| format!("bad hook input: {e}"))?;
    let (agent, name, tool) = normalize(&event)?;
    let cwd = match [&event["cwd"], &event["workspace_roots"][0]]
        .into_iter()
        .find_map(|v| v.as_str().filter(|p| !p.is_empty()))
    {
        Some(path) if std::path::Path::new(path).is_absolute() => PathBuf::from(path),
        Some(_) => return Err("hook cwd must be absolute".into()),
        None => crate::cwd()?,
    };
    let cfg = crate::config::load(&cwd)?;
    let (action, why) = crate::verdict(&cfg, cwd, "hook", false, |checker| {
        inspect(checker, name.as_deref(), &tool);
    })?;
    // Gemini has no interactive ask result, and Cursor only offers one for shell commands.
    let ask = !no_ask
        && match agent {
            Agent::Gemini => false,
            Agent::Cursor => name.as_deref() == Some("Shell"),
            Agent::Claude | Agent::Copilot => true,
        };
    let decision = match action {
        Action::Allow => "allow",
        Action::Ask if ask => "ask",
        _ => "deny",
    };
    let mut reason = format!("asafe: {why}");
    if decision == "deny" {
        let message = cfg.on_deny_message.as_deref().map(str::trim).filter(|s| !s.is_empty())
            .unwrap_or("Skip this action. Continue if you can complete the task without it. Otherwise, stop and explain what is blocked.");
        reason.push('\n');
        reason.push_str(message);
    }
    let out = match (agent, action) {
        // Cursor blocks a permission hook that prints no decision.
        (Agent::Cursor, Action::Allow) => json!({ "permission": "allow" }),
        (Agent::Cursor, _) => {
            json!({ "permission": decision, "user_message": reason, "agent_message": reason })
        }
        (_, Action::Allow) if why.is_empty() || agent == Agent::Copilot => {
            return Ok(ExitCode::SUCCESS);
        }
        (_, Action::Allow) => json!({ "systemMessage": reason }),
        (Agent::Gemini, _) => json!({ "decision": "deny", "reason": reason }),
        (Agent::Copilot, _) => {
            json!({ "permissionDecision": decision, "permissionDecisionReason": reason })
        }
        (Agent::Claude, _) => json!({ "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }}),
    };
    println!("{out}");
    Ok(ExitCode::SUCCESS)
}

/// Maps each agent's event onto a tool name and input that `inspect` understands.
fn normalize(event: &Value) -> Result<(Agent, Option<String>, Value), String> {
    if let Some(tool) = event["toolName"].as_str() {
        // Copilot CLI sends the arguments as a JSON-encoded string.
        let args = match &event["toolArgs"] {
            Value::String(text) => {
                serde_json::from_str(text).map_err(|e| format!("bad toolArgs: {e}"))?
            }
            other => other.clone(),
        };
        let name = match tool {
            "bash" => "Bash",
            "powershell" => "PowerShell",
            "view" => "Read",
            "edit" | "create" => "Write",
            other => other,
        };
        let input = json!({ "command": args["command"], "file_path": args["path"] });
        return Ok((Agent::Copilot, Some(name.to_owned()), input));
    }
    let named = || event["tool_name"].as_str().map(str::to_owned);
    match event["hook_event_name"].as_str() {
        None | Some("PreToolUse") => Ok((Agent::Claude, named(), event["tool_input"].clone())),
        Some("BeforeTool") => Ok((Agent::Gemini, named(), event["tool_input"].clone())),
        Some("beforeShellExecution") => Ok((
            Agent::Cursor,
            Some("Shell".into()),
            json!({ "command": event["command"] }),
        )),
        Some("beforeReadFile") => Ok((
            Agent::Cursor,
            Some("Read".into()),
            json!({ "file_path": event["file_path"] }),
        )),
        Some(name) => Err(format!("unexpected hook event {name}")),
    }
}

fn inspect(c: &mut Checker, name: Option<&str>, tool: &Value) {
    if let Some(name) = name.filter(|n| n.starts_with("mcp_")) {
        c.check_argv(vec![Some(name.to_owned())]);
        for field in ["path", "file_path", "notebook_path"] {
            if let Some(path) = tool[field].as_str() {
                c.check_path(path, true);
            }
        }
        if let Some(command) = tool["command"].as_str() {
            c.check_script(Dialect::platform(), command);
        }
        return;
    }
    let path = match name {
        Some("Bash" | "PowerShell" | "Cmd" | "run_shell_command" | "Shell") => {
            if let Some(cmd) = tool["command"].as_str() {
                if tool["dir_path"].as_str().is_some_and(|p| p != ".") {
                    c.flag(
                        Action::Ask,
                        "shell tool overrides its working directory".into(),
                    );
                }
                return c.check_script(
                    match name {
                        Some("Bash") => Dialect::Bash,
                        Some("PowerShell") => Dialect::PowerShell,
                        Some("Cmd") => Dialect::Cmd,
                        _ => Dialect::platform(),
                    },
                    cmd,
                );
            }
            None
        }
        Some("Read" | "read_file" | "Edit" | "Write" | "MultiEdit" | "write_file" | "replace") => {
            tool["file_path"].as_str()
        }
        Some("NotebookEdit") => tool["notebook_path"].as_str(),
        // Codex CLI sends the patch text, which names every file it touches.
        Some("apply_patch") if tool["command"].is_string() => {
            let mut files = tool["command"]
                .as_str()
                .unwrap()
                .lines()
                .filter_map(|line| {
                    [
                        "*** Add File: ",
                        "*** Update File: ",
                        "*** Delete File: ",
                        "*** Move to: ",
                    ]
                    .iter()
                    .find_map(|prefix| line.strip_prefix(prefix))
                });
            let Some(first) = files.next() else {
                return c.flag(Action::Ask, "patch names no files".into());
            };
            c.check_path(first.trim(), true);
            return files.for_each(|file| c.check_path(file.trim(), true));
        }
        // Older hook payloads sometimes omit tool_name.
        None if tool["command"].is_string() => {
            return c.check_script(Dialect::platform(), tool["command"].as_str().unwrap());
        }
        None => tool["file_path"].as_str(),
        _ => None,
    };
    if let Some(path) = path {
        c.check_path(path, !matches!(name, Some("Read" | "read_file")));
    } else {
        c.flag(
            Action::Ask,
            format!("tool {} requires review", name.unwrap_or("(unknown)")),
        );
    }
}

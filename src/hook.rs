use crate::check::{Action, Checker};
use crate::shell::Dialect;
use serde_json::{Value, json};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn run() -> Result<ExitCode, String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let event: Value = serde_json::from_str(&input).map_err(|e| format!("bad hook input: {e}"))?;
    let gemini = match event["hook_event_name"].as_str() {
        Some("BeforeTool") => true,
        None | Some("PreToolUse") => false,
        Some(name) => return Err(format!("unexpected hook event {name}")),
    };
    let cwd = match event["cwd"].as_str() {
        Some(path) if std::path::Path::new(path).is_absolute() => PathBuf::from(path),
        Some(_) => return Err("hook cwd must be absolute".into()),
        None => crate::cwd()?,
    };
    let cfg = crate::config::load(&cwd)?;
    let (action, why) = crate::verdict(&cfg, cwd, "hook", false, |checker| {
        inspect(checker, event["tool_name"].as_str(), &event["tool_input"]);
    })?;
    if action == Action::Allow && why.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let reason = format!("asafe: {why}");
    let out = if action == Action::Allow {
        json!({ "systemMessage": reason })
    } else if gemini {
        // BeforeTool has no interactive ask result.
        json!({ "decision": "deny", "reason": reason })
    } else {
        json!({ "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": if action == Action::Deny { "deny" } else { "ask" },
            "permissionDecisionReason": reason,
        }})
    };
    println!("{out}");
    Ok(ExitCode::SUCCESS)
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
        Some("Bash" | "PowerShell" | "Cmd" | "run_shell_command") => {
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

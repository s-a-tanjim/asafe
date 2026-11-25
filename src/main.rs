mod check;
mod sandbox;

use check::{Action, Checker, Config, Mode};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const USAGE: &str = "\
asafe - deterministic safety gate for commands run by coding agents

  asafe hook                       agent pre-tool hook (Claude Code PreToolUse JSON on stdin)
  asafe run [--rw PATH]... -- CMD  run CMD sandboxed: read anywhere, write only cwd, /tmp, --rw paths
  asafe check 'SHELL COMMAND'      print allow | ask | deny and the reasons
  asafe --path SCRIPT               same, for a shell script file
  asafe CMD [ARGS]...               run CMD if it is allowed, otherwise explain why not
  asafe init                       write rules to the config directory for editing

Exit status of check/--path: 0 allow, 2 deny, 3 ask (a human must approve).
Rules: $XDG_CONFIG_HOME/asafe/rules.json, tightened by ./.asafe.json";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Some("hook") => hook(),
        Some("run") => run(&args[1..]),
        Some("init") => init(),
        Some("check") => report(|c| c.check_script(&args[1..].join(" "))),
        Some("--path") => match args.get(1).map(std::fs::read_to_string) {
            Some(Ok(src)) => report(|c| c.check_script(&src)),
            _ => Err("usage: asafe --path SCRIPT (file must be readable)".into()),
        },
        Some(_) => guarded(&args),
    };
    result.unwrap_or_else(|e| {
        eprintln!("asafe: {e}");
        ExitCode::from(2)
    })
}

fn cwd() -> Result<PathBuf, String> {
    std::env::current_dir().map_err(|e| format!("cannot read current directory: {e}"))
}

/// Run a check and apply the mode: in warn mode nothing is blocked.
fn verdict(cfg: &Config, cwd: PathBuf, f: impl FnOnce(&mut Checker)) -> (Action, String) {
    let mut c = Checker::new(cfg, cwd);
    f(&mut c);
    let why = c.reasons.join("; ");
    if cfg.mode == Mode::Warn && c.action != Action::Allow {
        return (Action::Allow, format!("warning (warn mode, not blocked): {why}"));
    }
    (c.action, why)
}

fn report(f: impl FnOnce(&mut Checker)) -> Result<ExitCode, String> {
    let cwd = cwd()?;
    let (action, why) = verdict(&check::load(&cwd)?, cwd, f);
    println!("{}", format!("{action:?}").to_lowercase());
    if !why.is_empty() {
        eprintln!("asafe: {why}");
    }
    Ok(ExitCode::from(match action {
        Action::Allow => 0,
        Action::Deny => 2,
        Action::Ask => 3,
    }))
}

fn guarded(args: &[String]) -> Result<ExitCode, String> {
    let cwd = cwd()?;
    let (action, why) = verdict(&check::load(&cwd)?, cwd, |c| c.check_argv(args.iter().cloned().map(Some).collect()));
    if !why.is_empty() {
        eprintln!("asafe: {why}");
    }
    match action {
        Action::Allow => exec(args),
        Action::Deny => Ok(ExitCode::from(2)),
        Action::Ask => {
            eprintln!("asafe: not run. This command needs approval from a human; do not retry it another way.");
            Ok(ExitCode::from(3))
        }
    }
}

fn hook() -> Result<ExitCode, String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&input).map_err(|e| format!("bad hook input: {e}"))?;
    let cwd = match v["cwd"].as_str() {
        Some(p) => PathBuf::from(p),
        None => cwd()?,
    };
    let cfg = check::load(&cwd)?;
    let tool = &v["tool_input"];
    let (action, why) = verdict(&cfg, cwd.clone(), |c| {
        if let Some(cmd) = tool["command"].as_str() {
            c.check_script(cmd);
        } else if let Some(p) = tool["file_path"].as_str() {
            // File-edit tools: only guard the files that would let the agent disable asafe.
            if check::protected(&check::normalize(&cwd.join(p))) {
                c.action = Action::Deny;
                c.reasons.push(format!("`{p}` is asafe or agent configuration and cannot be edited by the agent"));
            }
        }
    });
    let out = match action {
        Action::Allow if why.is_empty() => return Ok(ExitCode::SUCCESS), // normal permission flow
        Action::Allow => serde_json::json!({ "systemMessage": format!("asafe: {why}") }),
        _ => serde_json::json!({ "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": if action == Action::Deny { "deny" } else { "ask" },
            "permissionDecisionReason": format!("asafe: {why}"),
        }}),
    };
    println!("{out}");
    Ok(ExitCode::SUCCESS)
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let cwd = cwd()?;
    // ponytail: all of /dev is writable so ttys, ptys and /dev/null work; device nodes are
    // still protected by ordinary file permissions.
    let mut rw = vec![cwd.clone(), "/tmp".into(), "/dev".into()];
    let expand = |p: &str| match p.strip_prefix("~/") {
        Some(rest) => check::home().join(rest),
        None => PathBuf::from(p),
    };
    rw.extend(check::load(&cwd)?.rw.iter().map(|p| expand(p)));
    let mut it = args.iter();
    let cmd = loop {
        match it.next().map(String::as_str) {
            Some("--rw") => rw.push(expand(it.next().ok_or("--rw needs a path")?)),
            Some("--") => break it.as_slice(),
            _ => return Err("usage: asafe run [--rw PATH]... -- CMD [ARGS]...".into()),
        }
    };
    if cmd.is_empty() {
        return Err("usage: asafe run [--rw PATH]... -- CMD [ARGS]...".into());
    }
    sandbox::restrict(&rw)?;
    exec(cmd)
}

fn init() -> Result<ExitCode, String> {
    let dir = check::config_dir();
    let path = dir.join("rules.json");
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    let legacy = check::legacy_config_dir().join("rules.json");
    let rules = match std::fs::read(&legacy) {
        Ok(rules) => rules,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => include_bytes!("../rules.default.json").to_vec(),
        Err(e) => return Err(format!("{}: {e}", legacy.display())),
    };
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(&path, rules).map_err(|e| e.to_string())?;
    println!("wrote {}", path.display());
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
fn exec(argv: &[String]) -> Result<ExitCode, String> {
    use std::os::unix::process::CommandExt;
    Err(format!("cannot run {}: {}", argv[0], Command::new(&argv[0]).args(&argv[1..]).exec()))
}

#[cfg(not(unix))]
fn exec(argv: &[String]) -> Result<ExitCode, String> {
    let status = Command::new(&argv[0]).args(&argv[1..]).status().map_err(|e| format!("cannot run {}: {e}", argv[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

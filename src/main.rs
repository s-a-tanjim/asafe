mod check;
mod config;
mod hook;
mod paths;
mod sandbox;
mod shell;

use check::{Action, Checker, Config, Mode};
use shell::Dialect;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const USAGE: &str = "\
asafe - deterministic safety gate for commands run by coding agents

  asafe hook [--no-ask]            agent hook event JSON on stdin (Claude Code, Gemini CLI,
                                   Codex CLI, Cursor, Copilot CLI); --no-ask denies instead of asking
  asafe run [--no-net] [--ro PATH]... [--rw PATH]... -- CMD
                                   run CMD under the platform sandbox
  asafe explain [--shell SHELL] 'COMMAND'    show the verdict and matched rules
  asafe check [--shell SHELL] 'COMMAND'      print allow | ask | deny and the reasons
  asafe --path [--shell SHELL] SCRIPT        check a script (.ps1, .cmd, .bat, .sh)
  asafe CMD [ARGS]...               run CMD if it is allowed, otherwise explain why not
  asafe init                       write rules to the config directory for editing
  asafe --version, -V              print the asafe version

SHELL is bash, powershell (pwsh), or cmd. Windows defaults to PowerShell.
Exit status of check/--path: 0 allow, 2 deny, 3 ask (a human must approve).
Rules: ~/.asafe/rules.json (%APPDATA%/asafe on Windows), overridden by .asafe.json";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Some("--version" | "-V") => {
            println!("asafe {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some("hook") => hook::run(&args[1..]),
        Some("run") => run(&args[1..]),
        Some("init") => init(),
        Some("check" | "explain" | "--path") => check_input(&args[0], &args[1..]),
        Some(_) => guarded(&args),
    };
    result.unwrap_or_else(|e| {
        eprintln!("asafe: {e}");
        ExitCode::from(2)
    })
}

fn check_input(source: &str, args: &[String]) -> Result<ExitCode, String> {
    let (dialect, args) = match args {
        [flag, name, rest @ ..] if flag == "--shell" => (Some(Dialect::parse(name)?), rest),
        [flag] if flag == "--shell" => return Err("--shell requires a shell name".into()),
        _ => (None, args),
    };
    if source != "--path" {
        let shell = dialect.unwrap_or_else(Dialect::platform);
        return report(source, |c| c.check_script(shell, &args.join(" ")));
    }
    let [path] = args else {
        return Err("usage: asafe --path [--shell SHELL] SCRIPT".into());
    };
    let file = std::path::Path::new(path);
    let shell = dialect.unwrap_or_else(|| Dialect::for_file(file));
    report("path", |c| {
        c.check_path(path, false);
        if c.action == Action::Allow {
            match shell.read_script(file) {
                Ok(src) => c.check_script(shell, &src),
                Err(e) => c.flag(Action::Deny, format!("cannot read script: {e}")),
            }
        }
    })
}

fn cwd() -> Result<PathBuf, String> {
    std::env::current_dir().map_err(|e| format!("cannot read current directory: {e}"))
}

/// Run a check and apply the mode: in warn mode nothing is blocked.
fn verdict(
    cfg: &Config,
    cwd: PathBuf,
    source: &str,
    explain: bool,
    f: impl FnOnce(&mut Checker),
) -> Result<(Action, String), String> {
    let mut c = Checker::new(cfg, cwd.clone());
    f(&mut c);
    let effective = if cfg.mode == Mode::Warn {
        Action::Allow
    } else {
        c.action
    };
    let entry = serde_json::json!({
        "time": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
        "cwd": cwd, "source": source, "verdict": c.action, "effective": effective, "rules": c.matched,
    });
    let dir = config::config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create audit directory: {e}"))?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut log = options
        .open(dir.join("audit.jsonl"))
        .map_err(|e| format!("cannot open audit log: {e}"))?;
    writeln_record(&mut log, &entry).map_err(|e| format!("cannot append audit log: {e}"))?;
    if explain {
        c.reasons.extend(c.matched.iter().map(|rule| {
            format!(
                "matched {}",
                serde_json::to_string(rule).expect("serializable rule")
            )
        }));
    }
    let why = c.reasons.join("; ");
    if effective != c.action {
        return Ok((
            effective,
            format!("warning (warn mode, not blocked): {why}"),
        ));
    }
    Ok((effective, why))
}

fn writeln_record(log: &mut std::fs::File, entry: &serde_json::Value) -> std::io::Result<()> {
    let mut line = entry.to_string();
    line.push('\n');
    log.lock()?;
    log.write_all(line.as_bytes())
}

fn report(source: &str, f: impl FnOnce(&mut Checker)) -> Result<ExitCode, String> {
    let cwd = cwd()?;
    let (action, why) = verdict(&check::load(&cwd)?, cwd, source, source == "explain", f)?;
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
    let mut snapshot = None;
    let cfg = check::load(&cwd)?;
    let (action, why) = verdict(&cfg, cwd, "guarded", false, |c| {
        if matches!(
            args[0].as_str(),
            "bash" | "sh" | "dash" | "zsh" | "/bin/bash" | "/bin/sh"
        ) && let Some(path) = args.get(1).filter(|p| !p.starts_with('-'))
        {
            c.check_path(path, false);
            if c.action == Action::Deny {
                return;
            }
            if !std::path::Path::new(path).is_file() {
                return c.flag(Action::Deny, "expected a regular shell script".into());
            }
            match std::fs::read_to_string(path) {
                Ok(src) => {
                    let mut argv = vec![args[0].clone(), "-c".into(), src];
                    argv.extend_from_slice(&args[1..]);
                    c.check_argv(argv.iter().cloned().map(Some).collect());
                    snapshot = Some(argv);
                }
                Err(e) => c.flag(Action::Deny, format!("cannot snapshot script: {e}")),
            }
        } else {
            c.check_argv(args.iter().cloned().map(Some).collect());
        }
    })?;
    if !why.is_empty() {
        eprintln!("asafe: {why}");
    }
    match action {
        Action::Allow => exec(snapshot.as_deref().unwrap_or(args)),
        Action::Deny => Ok(ExitCode::from(2)),
        Action::Ask => {
            eprintln!(
                "asafe: not run. This command needs approval from a human; do not retry it another way."
            );
            Ok(ExitCode::from(3))
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let cwd = cwd()?;
    let mut rw = vec![cwd.clone()];
    let expand = |p: &str| paths::expand(&cwd, p);
    rw.extend(check::load(&cwd)?.rw.iter().map(|p| expand(p)));
    let mut ro = Vec::new();
    let mut no_net = false;
    let mut it = args.iter();
    let cmd =
        loop {
            match it.next().map(String::as_str) {
                Some("--no-net") => no_net = true,
                Some("--ro") => ro.push(expand(it.next().ok_or("--ro needs a path")?)),
                Some("--rw") => rw.push(expand(it.next().ok_or("--rw needs a path")?)),
                Some("--") => break it.as_slice(),
                _ => return Err(
                    "usage: asafe run [--no-net] [--ro PATH]... [--rw PATH]... -- CMD [ARGS]..."
                        .into(),
                ),
            }
        };
    if cmd.is_empty() {
        return Err(
            "usage: asafe run [--no-net] [--ro PATH]... [--rw PATH]... -- CMD [ARGS]...".into(),
        );
    }
    sandbox::run(&ro, &rw, no_net, cmd)
}

fn init() -> Result<ExitCode, String> {
    let dir = check::config_dir();
    let path = dir.join("rules.json");
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    let rules = config::global_text()?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::File::create_new(&path)
        .and_then(|mut f| f.write_all(rules.as_bytes()))
        .map_err(|e| e.to_string())?;
    println!("wrote {}", path.display());
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
fn exec(argv: &[String]) -> Result<ExitCode, String> {
    use std::os::unix::process::CommandExt;
    Err(format!(
        "cannot run {}: {}",
        argv[0],
        Command::new(&argv[0]).args(&argv[1..]).exec()
    ))
}

#[cfg(not(unix))]
fn exec(argv: &[String]) -> Result<ExitCode, String> {
    let mut command = Command::new(&argv[0]);
    #[cfg(windows)]
    if let Some(tail) = shell::cmd_tail(argv) {
        use std::os::windows::process::CommandExt;
        command.raw_arg(tail);
    } else {
        command.args(&argv[1..]);
    }
    #[cfg(not(windows))]
    command.args(&argv[1..]);
    let status = command
        .status()
        .map_err(|e| format!("cannot run {}: {e}", argv[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

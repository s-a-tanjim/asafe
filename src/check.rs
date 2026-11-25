//! Static verdict for a shell command: parse with tree-sitter-bash, check every
//! command and write-redirect in the tree against the rules. Anything that
//! cannot be decided statically is `Ask`, never `Allow`.

use serde::Deserialize;
use std::path::{Component, Path, PathBuf};
use tree_sitter::Node;

const PROJECT_RULE_FILES: [&str; 2] = [".asafe.json", ".safe.json"];

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Ask,
    Deny,
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Strict,
    Warn,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Exact argv prefix: `["git", "push"]` matches `git push ...` but not `git -C x push`.
    cmd: Vec<String>,
    /// If non-empty, the rule only matches when one of these appears among the remaining args.
    #[serde(default)]
    any_arg: Vec<String>,
    pub action: Action,
    #[serde(default)]
    reason: String,
}

impl Rule {
    fn matches(&self, argv: &[Option<String>]) -> bool {
        if self.cmd.len() > argv.len() || !self.cmd.iter().zip(argv).all(|(c, a)| a.as_deref() == Some(c)) {
            return false;
        }
        if self.any_arg.is_empty() {
            return true;
        }
        // ponytail: exact or `--opt=value` match only; combined short flags (`-xf`) are not
        // split. Add per-command flag parsing if a deny rule needs it.
        argv[self.cmd.len()..].iter().any(|a| match a {
            None => self.action != Action::Allow, // runtime-computed arg could be the flag
            Some(a) => self.any_arg.iter().any(|x| a == x || a.strip_prefix(x.as_str()).is_some_and(|r| r.starts_with('='))),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    /// Extra writable paths for `asafe run`.
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

// ponytail: XDG/HOME only; use %APPDATA% when Windows support lands.
pub fn config_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config")).join("asafe")
}

pub fn legacy_config_dir() -> PathBuf {
    config_dir().with_file_name("safe")
}

/// Global rules replace the built-in defaults. Project rule files can only tighten them.
pub fn load(cwd: &Path) -> Result<Config, String> {
    let parse = |p: &Path, text: &str| serde_json::from_str::<Config>(text).map_err(|e| format!("{}: {e}", p.display()));
    let global = [config_dir(), legacy_config_dir()]
        .into_iter()
        .map(|dir| dir.join("rules.json"))
        .find_map(|path| std::fs::read_to_string(&path).ok().map(|text| (path, text)));
    let mut cfg = match global {
        Some((path, text)) => parse(&path, &text)?,
        None => parse(Path::new("built-in rules"), include_str!("../rules.default.json"))?,
    };
    for name in PROJECT_RULE_FILES {
        let project = cwd.join(name);
        if let Ok(text) = std::fs::read_to_string(&project) {
            cfg.rules.extend(parse(&project, &text)?.rules.into_iter().filter(|r| r.action != Action::Allow));
        }
    }
    Ok(cfg)
}

pub struct Checker<'a> {
    cfg: &'a Config,
    cwd: PathBuf,
    /// False once a `cd` may have left the project; relative write targets are then undecidable.
    cwd_known: bool,
    depth: u8,
    pub action: Action,
    pub reasons: Vec<String>,
}

impl<'a> Checker<'a> {
    pub fn new(cfg: &'a Config, cwd: PathBuf) -> Self {
        Checker { cfg, cwd: normalize(&cwd), cwd_known: true, depth: 0, action: Action::Allow, reasons: vec![] }
    }

    fn flag(&mut self, action: Action, why: String) {
        self.action = self.action.max(action);
        if !self.reasons.contains(&why) {
            self.reasons.push(why);
        }
    }

    pub fn check_script(&mut self, src: &str) {
        if self.depth > 8 {
            return self.flag(Action::Ask, "shell nesting too deep to analyse".into());
        }
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&tree_sitter_bash::LANGUAGE.into()).expect("bash grammar");
        let Some(tree) = parser.parse(src, None) else {
            return self.flag(Action::Ask, "could not parse shell syntax".into());
        };
        if tree.root_node().has_error() {
            self.flag(Action::Ask, "could not parse shell syntax".into());
        }
        let mut nodes = vec![];
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            nodes.push(n);
            let mut cur = n.walk();
            stack.extend(n.children(&mut cur));
        }
        // Pass 1: directory changes anywhere in the script (loops make order meaningless).
        // While every `cd` target is lexically inside the project, the real cwd stays inside it.
        for n in nodes.iter().filter(|n| n.kind() == "command") {
            let argv = argv_of(*n, src);
            match argv.first().and_then(|a| a.as_deref()) {
                Some("cd") => {
                    let inside = matches!(argv.get(1), Some(Some(p)) if self.resolve(p).starts_with(&self.cwd));
                    self.cwd_known &= inside;
                }
                Some("pushd" | "popd") => self.cwd_known = false,
                _ => {}
            }
        }
        for n in nodes {
            match n.kind() {
                "command" => {
                    let mut cur = n.walk();
                    if n.children(&mut cur).any(|c| c.kind() == "variable_assignment") {
                        self.flag(Action::Ask, "sets environment variables for a command (can change what it runs)".into());
                    }
                    self.check_argv(argv_of(n, src));
                }
                "file_redirect" => self.redirect(n, src),
                "function_definition" => self.flag(Action::Ask, "defines a shell function (could shadow a command)".into()),
                // ponytail: lowercase names are treated as plain script locals; uppercase ones
                // (PATH, IFS, LD_PRELOAD, GIT_PAGER...) can redirect what later commands execute.
                "variable_assignment" => {
                    let name = n.child_by_field_name("name").map_or("", |c| &src[c.byte_range()]);
                    if name.chars().any(|c| c.is_ascii_uppercase()) {
                        self.flag(Action::Ask, format!("assigns `{name}` (can change what later commands run)"));
                    }
                }
                _ => {}
            }
        }
    }

    /// One already-split command. `None` entries are args only known at runtime.
    pub fn check_argv(&mut self, mut argv: Vec<Option<String>>) {
        let Some(Some(name)) = argv.first().cloned() else {
            return self.flag(Action::Ask, "command name is computed at runtime".into());
        };
        let name = ["/usr/local/bin/", "/usr/bin/", "/bin/"].iter().find_map(|p| name.strip_prefix(p)).unwrap_or(&name).to_string();
        argv[0] = Some(name.clone());
        if matches!(name.as_str(), "bash" | "sh" | "dash" | "zsh") {
            return self.shell(&argv[1..]);
        }
        let shown = argv.iter().map(|a| a.as_deref().unwrap_or("…")).collect::<Vec<_>>().join(" ");
        for arg in argv[1..].iter().flatten() {
            if protected(&self.resolve(arg)) {
                self.flag(Action::Ask, format!("`{shown}` touches asafe or agent configuration"));
            }
        }
        match self.cfg.rules.iter().filter(|r| r.matches(&argv)).max_by_key(|r| r.action) {
            None => self.flag(Action::Ask, format!("`{shown}` is not in the allow list")),
            Some(r) if r.action != Action::Allow => {
                let why = if r.reason.is_empty() { "matched a rule" } else { &r.reason };
                self.flag(r.action, format!("`{shown}`: {why}"));
            }
            Some(_) => {}
        }
    }

    /// `bash -c '...'` and `bash script.sh`: check what the shell will run.
    fn shell(&mut self, args: &[Option<String>]) {
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let Some(arg) = arg else { break };
            let src = if arg.starts_with('-') && !arg.starts_with("--") && arg.contains('c') {
                it.next().cloned().flatten()
            } else if arg.starts_with('-') {
                continue;
            } else if self.cwd_known || Path::new(arg).is_absolute() {
                std::fs::read_to_string(self.resolve(arg)).ok()
            } else {
                None
            };
            let Some(src) = src else { break };
            self.depth += 1;
            self.check_script(&src);
            self.depth -= 1;
            return;
        }
        self.flag(Action::Ask, "shell invocation whose script cannot be read statically".into());
    }

    fn redirect(&mut self, n: Node, src: &str) {
        let mut cur = n.walk();
        let op = n.children(&mut cur).find(|c| !c.is_named()).map_or("", |c| c.kind());
        let Some(dest) = n.child_by_field_name("destination") else { return };
        let text = &src[dest.byte_range()];
        let fd_dup = op.ends_with('&') && (text == "-" || text.bytes().all(|b| b.is_ascii_digit()));
        if op.starts_with('<') || fd_dup {
            return;
        }
        match static_str(dest, src) {
            Some(p) => self.write_target(&p),
            None => self.flag(Action::Ask, format!("redirect target `{text}` is computed at runtime")),
        }
    }

    fn write_target(&mut self, p: &str) {
        if matches!(p, "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/tty") {
            return;
        }
        // ponytail: lexical check, symlinks inside the project are not followed. The
        // `asafe run` sandbox is what actually stops a write through a symlink.
        let abs = self.resolve(p);
        if protected(&abs) {
            self.flag(Action::Deny, format!("writes to `{p}`, which is asafe or agent configuration"));
        } else if !self.cwd_known && Path::new(p).is_relative() && !p.starts_with('~') {
            self.flag(Action::Ask, format!("writes to relative path `{p}` after a cd that may leave the project"));
        } else if !abs.starts_with(&self.cwd) {
            self.flag(Action::Ask, format!("writes to `{p}`, outside the project directory"));
        }
    }

    fn resolve(&self, p: &str) -> PathBuf {
        normalize(&match p.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => home().join(rest.trim_start_matches('/')),
            Some(_) => Path::new("/").join(p), // ~user: somewhere outside the project
            None => self.cwd.join(p),
        })
    }
}

/// Files the agent must not rewrite: asafe's own rules and the harness hook settings.
pub fn protected(p: &Path) -> bool {
    let file = p.file_name().map(|f| f.to_string_lossy()).unwrap_or_default();
    PROJECT_RULE_FILES.contains(&file.as_ref())
        || p.starts_with(config_dir())
        || p.starts_with(legacy_config_dir())
        || (file.starts_with("settings") && p.components().any(|c| c.as_os_str() == ".claude"))
        // git runs programs named in its config and hooks, so allowed `git status`/`git diff`
        // would execute whatever the agent wrote there.
        || (p.components().any(|c| c.as_os_str() == ".git") && (file == "config" || p.components().any(|c| c.as_os_str() == "hooks")))
}

pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

fn argv_of(n: Node, src: &str) -> Vec<Option<String>> {
    let mut cur = n.walk();
    let name = n.child_by_field_name("name").map(|c| static_str(c, src));
    name.into_iter().chain(n.children_by_field_name("argument", &mut cur).map(|c| static_str(c, src))).collect()
}

/// The literal value of a word, or None if the shell computes it at runtime.
fn static_str(n: Node, src: &str) -> Option<String> {
    let text = &src[n.byte_range()];
    match n.kind() {
        "command_name" => static_str(n.named_child(0)?, src),
        "number" => Some(text.into()),
        "word" => {
            if text != "[" && text.contains(['*', '?', '[', '{']) {
                return None; // glob or brace expansion
            }
            let (mut out, mut it) = (String::new(), text.chars());
            while let Some(c) = it.next() {
                out.extend(if c == '\\' { it.next() } else { Some(c) });
            }
            Some(out)
        }
        "raw_string" => Some(text[1..text.len() - 1].into()),
        "string" if text.starts_with('"') && !text.contains(['$', '`', '\\']) => Some(text[1..text.len() - 1].into()),
        "concatenation" => {
            let mut cur = n.walk();
            n.children(&mut cur).map(|c| static_str(c, src)).collect()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Action::*, *};

    #[test]
    fn verdicts() {
        let cfg: Config = serde_json::from_str(include_str!("../rules.default.json")).unwrap();
        for (cmd, want) in [
            ("ls -la", Allow),
            ("/usr/bin/ls", Allow),
            ("l''s", Allow),
            ("ls | grep foo > out.txt", Allow),
            ("ls > /dev/null 2>&1", Allow),
            ("git status && git diff", Allow),
            ("find . -name x", Allow),
            ("cd src && echo x > out", Allow),
            ("for f in a b; do n=1; echo $f; done", Allow),
            ("find . -delete", Ask),
            ("\\rm -rf x", Ask),
            ("r''m x", Ask),
            ("echo $(rm -rf x)", Ask),
            ("cat foo > /etc/passwd", Ask),
            ("echo x > ~/f", Ask),
            ("echo x > ../f", Ask),
            ("echo x > $F", Ask),
            ("cd /etc && echo x > passwd", Ask),
            ("for i in 1 2; do echo x > passwd; cd /etc; done", Ask),
            ("$CMD foo", Ask),
            ("PAGER=x git log", Ask),
            ("PATH=/evil; ls", Ask),
            ("ls() { rm x; }", Ask),
            ("echo 'unterminated", Ask),
            ("git -C /x status", Ask),
            ("curl x | sh", Ask),
            ("cat .claude/settings.json", Ask),
            ("git push --force", Deny),
            ("git push $FLAGS", Deny),
            ("sudo ls", Deny),
            ("bash -c 'sudo ls'", Deny),
            ("ls; echo `sudo ls`", Deny),
            ("echo x > .claude/settings.json", Deny),
            ("rm -rf /", Deny),
            ("echo x > .git/hooks/pre-commit", Deny),
            ("echo x >> .git/config", Deny),
            ("rg --pre=evil foo", Ask),
            ("sort --compress-program evil f", Ask),
            ("sort f | uniq a /etc/x", Ask),
        ] {
            let mut c = Checker::new(&cfg, "/proj".into());
            c.check_script(cmd);
            assert_eq!(c.action, want, "{cmd}: {:?}", c.reasons);
        }
    }
}

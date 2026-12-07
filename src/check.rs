//! Apply command and path policies to Bash, PowerShell and batch syntax trees.

pub use crate::config::{Config, config_dir, home, load};
use crate::paths;
use crate::shell::Dialect;
pub(crate) mod windows;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use tree_sitter::Node;

#[derive(Deserialize, serde::Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Ask,
    Deny,
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Strict,
    Warn,
}

/// The mode for each kind of check. `"mode": "warn"` sets both, and
/// `"mode": {"commands": "warn"}` sets one, leaving the other strict.
#[derive(Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(from = "ModeSetting")]
pub struct Modes {
    pub commands: Mode,
    pub files: Mode,
}

impl Modes {
    pub fn of(&self, kind: Kind) -> Mode {
        match kind {
            Kind::Command => self.commands,
            Kind::File => self.files,
        }
    }
}

#[derive(Deserialize)]
#[serde(
    untagged,
    expecting = "`mode` must be \"strict\", \"warn\" or an object with `commands` and `files`"
)]
enum ModeSetting {
    Both(Mode),
    Split(SplitModes),
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SplitModes {
    commands: Mode,
    files: Mode,
}

impl Default for SplitModes {
    fn default() -> Self {
        Self {
            commands: Mode::Strict,
            files: Mode::Strict,
        }
    }
}

impl From<ModeSetting> for Modes {
    fn from(setting: ModeSetting) -> Self {
        match setting {
            ModeSetting::Both(mode) => Self {
                commands: mode,
                files: mode,
            },
            ModeSetting::Split(SplitModes { commands, files }) => Self { commands, files },
        }
    }
}

/// What a finding is about. File access covers secret paths and
/// `.agentignore`; every other check, including protected configuration,
/// is a command check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Command,
    File,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_parameters: Option<Vec<String>>,
    #[serde(skip)]
    pub catalog: bool,
    /// Exact argv prefix: `["git", "push"]` matches `git push ...` but not `git -C x push`.
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<Dialect>,
    /// If non-empty, the rule only matches when one of these appears among the remaining args.
    #[serde(default)]
    any_arg: Vec<String>,
    /// Number of raw argv entries following the prefix, including options.
    #[serde(default)]
    max_args: Option<usize>,
    #[serde(default)]
    max_operands: Option<usize>,
    /// Match if any operand resolves outside the invocation directory.
    #[serde(default)]
    outside_project: bool,
    pub action: Action,
    #[serde(default)]
    pub reason: String,
}

/// Stop option parsing at the first possible operand. Some tools do this in
/// POSIX mode, making a later dash-prefixed word a real filename.
fn operands<'a>(
    args: &'a [Option<String>],
    dialect: Option<Dialect>,
    name: &str,
) -> impl Iterator<Item = &'a Option<String>> {
    let mut options = true;
    args.iter().filter(move |arg| match arg.as_deref() {
        Some(arg) if dialect == Some(Dialect::Cmd) => {
            let switch = arg.to_ascii_lowercase();
            match name {
                "del" | "erase" => {
                    !matches!(switch.as_str(), "/f" | "/p" | "/q" | "/s" | "/a")
                        && !switch.starts_with("/a:")
                }
                "rd" | "rmdir" => !matches!(switch.as_str(), "/s" | "/q"),
                _ => true,
            }
        }
        Some("--") if options => {
            options = false;
            false
        }
        Some(arg) if options && arg.starts_with('-') && arg != "-" => false,
        _ => {
            options = false;
            true
        }
    })
}

impl Rule {
    pub fn catalog(scope: &str, shell: Option<Dialect>, command: &str, reason: &str) -> Self {
        Self {
            id: Some(format!("catalog.{scope}.{}", command.replace(' ', "/"))),
            cmd: command.split_whitespace().map(str::to_owned).collect(),
            shell,
            catalog: true,
            action: Action::Ask,
            reason: reason.to_owned(),
            any_arg: vec![],
            max_args: None,
            max_operands: None,
            outside_project: false,
            allowed_parameters: None,
        }
    }

    pub fn same_selector(&self, other: &Self) -> bool {
        self.shell == other.shell
            && self.cmd == other.cmd
            && self.any_arg == other.any_arg
            && self.max_operands == other.max_operands
            && self.max_args == other.max_args
            && self.outside_project == other.outside_project
    }

    fn matches(
        &self,
        argv: &[Option<String>],
        checker: &Checker,
        dialect: Option<Dialect>,
    ) -> bool {
        if self.shell.is_some() && self.shell != dialect {
            return false;
        }
        let windows = matches!(dialect, Some(Dialect::Cmd | Dialect::PowerShell))
            || (dialect.is_none() && cfg!(windows));
        if self.cmd.len() > argv.len()
            || !self.cmd.iter().zip(argv).enumerate().all(|(i, (c, a))| {
                a.as_ref().is_some_and(|arg| {
                    if windows && i == 0 {
                        arg.eq_ignore_ascii_case(c)
                            || (dialect == Some(Dialect::PowerShell)
                                && arg == &windows::command_name(dialect, c))
                            || ((self.shell.is_none() || self.action != Action::Allow)
                                && arg.rsplit_once('.').is_some_and(|(base, ext)| {
                                    ext.eq_ignore_ascii_case("exe") && base.eq_ignore_ascii_case(c)
                                }))
                    } else if (matches!(self.shell, Some(Dialect::PowerShell | Dialect::Cmd))
                        && c.starts_with(['-', '/']))
                        // Windows programs ignore case in subcommands and `/` switches.
                        // Dash options keep their case: `-v` and `-V` can differ.
                        || (windows && !c.starts_with('-'))
                    {
                        arg.eq_ignore_ascii_case(c)
                    } else {
                        arg == c
                    }
                })
            })
        {
            return false;
        }
        let rest = &argv[self.cmd.len()..];
        let operands = || operands(rest, dialect, argv[0].as_deref().unwrap_or(""));
        if self.max_args.is_some_and(|limit| rest.len() > limit) {
            return false;
        }
        if self
            .max_operands
            .is_some_and(|limit| operands().count() > limit)
        {
            return false;
        }
        if self.outside_project {
            let uncertain = self.action != Action::Allow;
            if !operands().any(|arg| {
                let Some(p) = arg else { return uncertain };
                checker
                    .resolve(&windows::policy_path(p, dialect))
                    .map_or(uncertain, |abs| {
                        !abs.starts_with(&checker.cwd)
                            || (!checker.cwd_known && Path::new(p).is_relative() && uncertain)
                    })
            }) {
                return false;
            }
        }
        self.any_arg.is_empty()
            || rest.iter().any(|a| match a {
                None => self.action != Action::Allow,
                Some(arg) => self.any_arg.iter().any(|flag| {
                    let long = arg.split('=').next().unwrap_or(arg);
                    let parameter = arg.split(':').next().unwrap_or(arg);
                    (matches!(self.shell, Some(Dialect::Cmd | Dialect::PowerShell))
                        && arg.eq_ignore_ascii_case(flag))
                        // A restrictive rule also catches `/S`, `/s:host` and `/Add`
                        // when a Windows shell runs the program.
                        || (windows
                            && self.action != Action::Allow
                            && (arg.eq_ignore_ascii_case(flag)
                                || (flag.starts_with('/')
                                    && arg
                                        .split_once(':')
                                        .is_some_and(|(name, _)| name.eq_ignore_ascii_case(flag)))))
                        || (self.action != Action::Allow
                            && self.shell == Some(Dialect::PowerShell)
                            && parameter.starts_with('-')
                            && parameter.len() > 1
                            && flag
                                .get(..parameter.len())
                                .is_some_and(|p| p.eq_ignore_ascii_case(parameter)))
                        || arg == flag
                        || (self.action != Action::Allow
                            && long.starts_with("--")
                            && long.len() > 2
                            && flag.starts_with(long))
                        || arg.strip_prefix(flag).is_some_and(|s| s.starts_with('='))
                        || (self.action != Action::Allow
                            && flag.len() == 2
                            && flag.starts_with('-')
                            && arg.starts_with('-')
                            && !arg.starts_with("--")
                            && arg[1..].contains(&flag[1..]))
                }),
            })
    }
}

pub struct Checker<'a> {
    cfg: &'a Config,
    cwd: PathBuf,
    /// False once a `cd` may have left the project; relative write targets are then undecidable.
    cwd_known: bool,
    depth: u8,
    pub matched: Vec<&'a Rule>,
    /// The strictest verdict from every check.
    pub action: Action,
    /// The strictest verdict from each kind of check.
    pub command_action: Action,
    pub file_action: Action,
    pub reasons: Vec<(Kind, String)>,
}

impl<'a> Checker<'a> {
    pub fn new(cfg: &'a Config, cwd: PathBuf) -> Self {
        Checker {
            cfg,
            cwd: paths::resolve(&cwd).unwrap_or(cwd),
            cwd_known: true,
            depth: 0,
            matched: vec![],
            action: Action::Allow,
            command_action: Action::Allow,
            file_action: Action::Allow,
            reasons: vec![],
        }
    }

    pub fn flag(&mut self, action: Action, why: String) {
        self.flag_as(Kind::Command, action, why);
    }

    /// Record a finding about access to a secret or excluded file.
    pub fn flag_file(&mut self, action: Action, why: String) {
        self.flag_as(Kind::File, action, why);
    }

    fn flag_as(&mut self, kind: Kind, action: Action, why: String) {
        self.action = self.action.max(action);
        let slot = match kind {
            Kind::Command => &mut self.command_action,
            Kind::File => &mut self.file_action,
        };
        *slot = (*slot).max(action);
        if !self.reasons.iter().any(|(_, r)| *r == why) {
            self.reasons.push((kind, why));
        }
    }

    pub fn check_script(&mut self, dialect: Dialect, src: &str) {
        if self.depth > 8 {
            return self.flag(Action::Ask, "shell nesting too deep to analyse".into());
        }
        self.depth += 1;
        match dialect {
            Dialect::Bash => self.bash_script(src),
            Dialect::PowerShell | Dialect::Cmd => windows::check(self, dialect, src),
        }
        self.depth -= 1;
    }

    fn bash_script(&mut self, src: &str) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .expect("bash grammar");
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
        // A relative operand following any directory change has an unknown base.
        for n in nodes.iter().filter(|n| n.kind() == "command") {
            let argv = argv_of(*n, src);
            match argv.first().and_then(|a| a.as_deref()) {
                Some("cd") => {
                    self.cwd_known &= matches!(argv.get(1), Some(Some(p)) if p == ".");
                }
                Some("pushd" | "popd") => self.cwd_known = false,
                _ => {}
            }
        }
        for n in nodes {
            match n.kind() {
                "command" => {
                    let mut cur = n.walk();
                    if n.children(&mut cur)
                        .any(|c| c.kind() == "variable_assignment")
                    {
                        self.flag(
                            Action::Ask,
                            "sets environment variables for a command (can change what it runs)"
                                .into(),
                        );
                    }
                    self.argv_in(Some(Dialect::Bash), argv_of(n, src));
                }
                "file_redirect" => self.redirect(n, src),
                "function_definition" => self.flag(
                    Action::Ask,
                    "defines a shell function (could shadow a command)".into(),
                ),
                // ponytail: lowercase names are treated as plain script locals; uppercase ones
                // (PATH, IFS, LD_PRELOAD, GIT_PAGER...) can redirect what later commands execute.
                "variable_assignment" => {
                    let name = n
                        .child_by_field_name("name")
                        .map_or("", |c| &src[c.byte_range()]);
                    if name.chars().any(|c| c.is_ascii_uppercase()) {
                        self.flag(
                            Action::Ask,
                            format!("assigns `{name}` (can change what later commands run)"),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    /// One already-split command. `None` entries are args only known at runtime.
    pub fn check_argv(&mut self, argv: Vec<Option<String>>) {
        self.argv_in(
            if cfg!(windows) {
                None
            } else {
                Some(Dialect::Bash)
            },
            argv,
        );
    }

    fn argv_in(&mut self, dialect: Option<Dialect>, mut argv: Vec<Option<String>>) {
        let Some(Some(name)) = argv.first().cloned() else {
            return self.flag(Action::Ask, "command name is computed at runtime".into());
        };
        if let Some(shell) = windows::interpreter(&name) {
            if name.contains(['/', '\\']) {
                self.flag(
                    Action::Ask,
                    "path-qualified interpreter requires review".into(),
                );
            }
            self.command_rule(dialect, &argv, false);
            return windows::invocation(self, shell, &argv[1..]);
        }
        let win = matches!(dialect, Some(Dialect::PowerShell | Dialect::Cmd))
            || (dialect.is_none() && cfg!(windows));
        let name = if win {
            windows::command_name(dialect, &name)
        } else {
            name
        };
        if win
            && matches!(
                name.rsplit_once('.').map(|(_, extension)| extension),
                Some("cmd" | "bat" | "ps1" | "psm1")
            )
        {
            self.flag(
                Action::Deny,
                "a mutable script cannot be approved by filename".into(),
            );
        }
        let name = if !win {
            ["/usr/local/bin/", "/usr/bin/", "/bin/"]
                .iter()
                .find_map(|p| name.strip_prefix(p))
                .unwrap_or(&name)
                .to_string()
        } else {
            name
        };
        argv[0] = Some(name.clone());
        if matches!(name.as_str(), "bash" | "sh" | "dash" | "zsh") {
            return self.shell(&argv[1..]);
        }
        if win {
            windows::check_arguments(self, &name, &argv[1..]);
        }
        for arg in &argv[1..] {
            match arg {
                Some(arg) => {
                    if matches!(name.as_str(), "git" | "git.exe")
                        && let Some((_, file)) = arg.split_once(':')
                    {
                        self.check_path(&windows::policy_path(file, dialect), false);
                    }
                    let path = windows::policy_path(arg, dialect);
                    if dialect == Some(Dialect::PowerShell)
                        && arg.starts_with('-')
                        && let Some((_, value)) = arg.split_once(':')
                    {
                        self.check_path(&windows::policy_path(value, dialect), false);
                    }
                    self.check_path(
                        &path,
                        matches!(
                            name.as_str(),
                            "rm" | "mkdir"
                                | "touch"
                                | "remove-item"
                                | "del"
                                | "erase"
                                | "rd"
                                | "rmdir"
                                | "set-content"
                                | "add-content"
                                | "out-file"
                                | "copy-item"
                                | "move-item"
                                | "new-item"
                        ),
                    );
                    if let Some(value) = arg.strip_prefix("-f").filter(|v| !v.is_empty()) {
                        self.check_path(&windows::policy_path(value, dialect), false);
                    }
                    if let Some((_, value)) = arg.split_once('=') {
                        self.check_path(&windows::policy_path(value, dialect), false);
                    }
                }
                None if !matches!(name.as_str(), "echo" | "true" | "false") => {
                    self.flag(Action::Ask, "argument is computed at runtime".into())
                }
                _ => {}
            }
        }
        self.command_rule(dialect, &argv, true);
    }

    fn command_rule(
        &mut self,
        dialect: Option<Dialect>,
        argv: &[Option<String>],
        require_match: bool,
    ) {
        let shown = argv
            .iter()
            .map(|a| a.as_deref().unwrap_or("…"))
            .collect::<Vec<_>>()
            .join(" ");
        let name = argv[0].as_deref().unwrap_or_default();
        let builtin_parameter = if dialect == Some(Dialect::PowerShell) {
            argv[1..]
                .iter()
                .flatten()
                .find(|arg| crate::config::unsupported_builtin_parameter(name, arg))
        } else {
            None
        };
        let unsupported = |rule: &Rule| {
            let allowed = rule.allowed_parameters.as_ref()?;
            argv[1..].iter().flatten().find(|arg| {
                arg.starts_with('-') && !allowed.iter().any(|param| param.eq_ignore_ascii_case(arg))
            })
        };
        let matching = self
            .cfg
            .candidates(name)
            .filter(|r| (!r.catalog || require_match) && r.matches(argv, self, dialect));
        // Explicit policy wins over catalogue defaults. Among catalogue entries,
        // prefer the longest documented command prefix for a useful explanation.
        let best = matching
            .map(|r| {
                let param = builtin_parameter.or_else(|| unsupported(r));
                let action = if param.is_some() {
                    r.action.max(Action::Ask)
                } else {
                    r.action
                };
                (r, action, param)
            })
            .max_by_key(|(r, action, _)| (!r.catalog, *action, r.cmd.len()));
        let Some((rule, action, param)) = best else {
            if require_match {
                self.flag(Action::Ask, format!("`{shown}` is not in the allow list"));
            }
            return;
        };
        self.matched.push(rule);
        if action != Action::Allow {
            let reason = match param {
                Some(arg) if action == Action::Ask => format!("unsupported parameter `{arg}`"),
                _ if !rule.reason.is_empty() => rule.reason.clone(),
                _ => "matched a rule".into(),
            };
            self.flag(action, format!("`{shown}`: {reason}"));
        }
    }

    /// A literal -c argument is part of the checked request. A filename can change.
    fn shell(&mut self, args: &[Option<String>]) {
        if let [Some(option), Some(src), ..] = args
            && option == "-c"
        {
            self.check_script(Dialect::Bash, src);
        } else if matches!(args.first(), Some(Some(path)) if !path.starts_with('-')) {
            self.flag(Action::Deny, "mutable shell script: use the guarded asafe SHELL SCRIPT command to execute a checked snapshot".into());
        } else {
            self.flag(
                Action::Ask,
                "shell invocation whose script cannot be read statically".into(),
            );
        }
    }

    fn redirect(&mut self, n: Node, src: &str) {
        let mut cur = n.walk();
        let op = n
            .children(&mut cur)
            .find(|c| !c.is_named())
            .map_or("", |c| c.kind());
        let Some(dest) = n.child_by_field_name("destination") else {
            return;
        };
        let text = &src[dest.byte_range()];
        let fd_dup = op.ends_with('&') && (text == "-" || text.bytes().all(|b| b.is_ascii_digit()));
        if fd_dup {
            return;
        }
        match static_str(dest, src) {
            Some(p) if op == "<" => self.check_path(&p, false),
            Some(p)
                if matches!(
                    p.as_str(),
                    "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/tty"
                ) => {}
            Some(p) => self.write_target(&p),
            None => self.flag(
                Action::Ask,
                format!("redirect target `{text}` is computed at runtime"),
            ),
        }
    }

    fn write_target(&mut self, p: &str) {
        self.check_path(p, true);
        let Ok(abs) = self.resolve(p) else { return };
        if !abs.starts_with(&self.cwd) {
            self.flag(
                Action::Ask,
                format!("writes to `{p}`, outside the project directory"),
            );
        }
    }

    fn resolve(&self, p: &str) -> std::io::Result<PathBuf> {
        #[cfg(windows)]
        if windows::special_path(p) {
            return Err(std::io::Error::other("ambiguous Windows path"));
        }
        paths::resolve(&paths::expand(&self.cwd, p))
    }

    pub fn check_path(&mut self, p: &str, write: bool) {
        // File access findings do not end the check: in warn mode for files,
        // the command checks below must still apply to the same path.
        let literal = paths::expand(&self.cwd, p);
        if let Some(name) = paths::secret_match(&literal) {
            self.flag_file(
                Action::Deny,
                format!("`{p}` is a secret path (matches `{name}`)"),
            );
        }
        let Ok(abs) = self.resolve(p) else {
            return self.flag(Action::Ask, format!("cannot resolve path `{p}`"));
        };
        if let Some(name) = paths::secret_match(&abs) {
            self.flag_file(
                Action::Deny,
                format!("`{p}` is a secret path (matches `{name}`)"),
            );
        }
        match [&abs, &literal]
            .into_iter()
            .map(|path| paths::agent_ignored(path))
            .collect::<std::io::Result<Vec<_>>>()
        {
            Ok(found) if found.contains(&true) => self.flag_file(
                Action::Deny,
                format!("`{p}` is excluded by {}", paths::AGENTIGNORE),
            ),
            Ok(_) => {}
            Err(e) => self.flag_file(
                Action::Ask,
                format!("cannot read exclusions for `{p}`: {e}"),
            ),
        }
        if protected(&abs) || protected(&literal) {
            self.flag(
                if write { Action::Deny } else { Action::Ask },
                format!("`{p}` is protected configuration"),
            );
        } else if !self.cwd_known && literal != Path::new(p) && !p.starts_with('~') {
            self.flag(
                Action::Ask,
                format!("relative path `{p}` after a directory change"),
            );
        } else if p.starts_with('~') && !p.starts_with("~/") && p != "~" {
            self.flag(Action::Ask, format!("cannot resolve user home in `{p}`"));
        }
    }
}

/// Files the agent must not rewrite: asafe's own rules, `.agentignore` and the harness hook settings.
pub fn protected(p: &Path) -> bool {
    let file = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let component = |name: &str| {
        p.components()
            .any(|c| c.as_os_str().eq_ignore_ascii_case(name))
    };
    static CONFIG_ROOTS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
    let roots = CONFIG_ROOTS.get_or_init(|| {
        std::iter::once(config_dir())
            .chain(crate::config::legacy_dirs())
            .flat_map(|path| {
                let canonical = path.canonicalize().ok();
                std::iter::once(path).chain(canonical)
            })
            .collect()
    });
    matches!(
        file.as_str(),
        ".asafe.json" | ".safe.json" | paths::AGENTIGNORE
    ) || roots.iter().any(|d| p.starts_with(d))
        || component(".asafe")
        || crate::config::legacy_dirs()
            .iter()
            .any(|d| p.starts_with(d))
        || (file.starts_with("settings") && (component(".claude") || component(".gemini")))
        || (component(".git") && (file == "config" || component("hooks")))
}

fn argv_of(n: Node, src: &str) -> Vec<Option<String>> {
    let mut cur = n.walk();
    let name = n.child_by_field_name("name").map(|c| static_str(c, src));
    name.into_iter()
        .chain(
            n.children_by_field_name("argument", &mut cur)
                .map(|c| static_str(c, src)),
        )
        .collect()
}

/// The literal value of a word, or None if the shell computes it at runtime.
fn static_str(n: Node, src: &str) -> Option<String> {
    let text = &src[n.byte_range()];
    match n.kind() {
        "command_name" => static_str(n.named_child(0)?, src),
        "simple_expansion" | "expansion" if matches!(text, "$HOME" | "${HOME}") => {
            Some(home().to_string_lossy().into_owned())
        }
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
        "string" if text.starts_with('"') && !text.contains(['$', '`', '\\']) => {
            Some(text[1..text.len() - 1].into())
        }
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
        let cfg = crate::config::defaults().unwrap();
        for (cmd, want) in [
            ("ls -la", Allow),
            ("/usr/bin/ls", Allow),
            ("l''s", Allow),
            ("ls | grep foo > out.txt", Allow),
            ("ls > /dev/null 2>&1", Allow),
            ("git status && git diff", Allow),
            ("find . -name x", Allow),
            ("cd src && echo x > out", Ask),
            ("for f in a b; do n=1; echo $f; done", Allow),
            ("find . -delete", Ask),
            ("\\rm -rf x", Ask),
            ("r''m x", Allow),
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
            c.check_script(Dialect::Bash, cmd);
            assert_eq!(c.action, want, "{cmd}: {:?}", c.reasons);
        }
    }
}

use crate::check::windows::command_name;
use crate::check::{Action, Mode, Rule};
use crate::shell::Dialect;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Base {
    Builtin,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct PolicyFile {
    extends: Option<Base>,
    mode: Mode,
    on_deny_message: Option<String>,
    rw: Vec<String>,
    override_projects: Vec<PathBuf>,
    overrides: BTreeMap<String, Action>,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulePack {
    shell: Option<Dialect>,
    rules: Vec<Rule>,
    review_commands: BTreeMap<String, Vec<String>>,
}

const POWERSHELL: &str = include_str!("../rules/powershell.json");
const PACKS: [(&str, Option<Dialect>, &str); 4] = [
    ("shared", None, include_str!("../rules/shared.json")),
    (
        "bash",
        Some(Dialect::Bash),
        include_str!("../rules/bash.json"),
    ),
    ("powershell", Some(Dialect::PowerShell), POWERSHELL),
    ("cmd", Some(Dialect::Cmd), include_str!("../rules/cmd.json")),
];

#[derive(Default)]
pub struct Config {
    pub mode: Mode,
    pub on_deny_message: Option<String>,
    pub rw: Vec<String>,
    rules: Vec<Rule>,
    by_name: HashMap<String, Vec<usize>>,
}

impl Config {
    fn index(&mut self) -> Result<(), String> {
        self.by_name.clear();
        let mut ids = HashSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if let Some(id) = &rule.id
                && (id.is_empty() || !ids.insert(id))
            {
                return Err(format!("empty or duplicate rule ID `{id}`"));
            }
            let name = rule.cmd[0].to_ascii_lowercase();
            let alias = command_name(Some(Dialect::PowerShell), &name);
            if alias != name {
                self.by_name.entry(alias).or_default().push(i);
            }
            self.by_name.entry(name).or_default().push(i);
        }
        Ok(())
    }

    pub fn candidates(&self, command: &str) -> impl Iterator<Item = &Rule> {
        let key = command.to_ascii_lowercase();
        let exact = self.by_name.get(&key);
        let bare = key
            .strip_suffix(".exe")
            .and_then(|stem| self.by_name.get(stem));
        exact
            .into_iter()
            .chain(bare)
            .flatten()
            .map(|&i| &self.rules[i])
    }
}

// Cmdlet parameter checks also apply to legacy replacement policies. Read only
// the authored rules here, leaving the reference catalogue out of this lookup.
pub fn unsupported_builtin_parameter(name: &str, arg: &str) -> bool {
    #[derive(Deserialize)]
    struct ParameterRules {
        rules: Vec<Rule>,
    }
    static PARAMETERS: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    arg.starts_with('-')
        && PARAMETERS
            .get_or_init(|| {
                let pack: ParameterRules =
                    serde_json::from_str(POWERSHELL).expect("bundled PowerShell pack");
                pack.rules
                    .into_iter()
                    .filter_map(|r| Some((r.cmd[0].to_ascii_lowercase(), r.allowed_parameters?)))
                    .collect()
            })
            .get(name)
            .is_some_and(|list| !list.iter().any(|p| p.eq_ignore_ascii_case(arg)))
}

fn validate(rule: &Rule) -> Result<(), String> {
    if rule.cmd.is_empty() || rule.cmd.iter().any(String::is_empty) {
        return Err("empty command prefix".into());
    }
    if let Some(params) = &rule.allowed_parameters
        && (rule.shell != Some(Dialect::PowerShell) || params.iter().any(|p| !p.starts_with('-')))
    {
        return Err("allowed_parameters requires a PowerShell rule and named parameters".into());
    }
    Ok(())
}

fn builtin_rules() -> Result<Vec<Rule>, String> {
    let mut rules = Vec::new();
    for (scope, shell, text) in PACKS {
        let pack: RulePack =
            serde_json::from_str(text).map_err(|e| format!("{scope}.json: {e}"))?;
        if pack.shell != shell {
            return Err(format!("incorrect scope in {scope}.json"));
        }
        for mut rule in pack.rules {
            if rule.shell.is_some() || rule.id.is_none() {
                return Err(format!("expected file scope and rule ID in {scope}.json"));
            }
            rule.shell = shell;
            validate(&rule)?;
            rules.push(rule);
        }
        for (reason, commands) in pack.review_commands {
            for command in commands {
                let rule = Rule::catalog(scope, shell, &command, &reason);
                validate(&rule)?;
                rules.push(rule);
            }
        }
    }
    Ok(rules)
}

#[cfg(test)]
pub fn defaults() -> Result<Config, String> {
    let mut cfg = Config {
        rules: builtin_rules()?,
        ..Config::default()
    };
    cfg.index()?;
    Ok(cfg)
}

pub fn home() -> PathBuf {
    std::env::home_dir().expect("cannot locate home directory")
}

pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(dir) = std::env::var_os("APPDATA") {
        return PathBuf::from(dir).join("asafe");
    }
    home().join(".asafe")
}

pub fn legacy_dirs() -> [PathBuf; 2] {
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config"));
    [root.join("asafe"), root.join("safe")]
}

pub fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn global_text() -> Result<String, String> {
    for dir in std::iter::once(config_dir()).chain(legacy_dirs()) {
        let path = dir.join("rules.json");
        if let Some(text) = read_optional(&path)? {
            parse(&path, &text)?;
            return Ok(text);
        }
    }
    Ok(include_str!("../rules.default.json").into())
}

fn parse(path: &Path, text: &str) -> Result<PolicyFile, String> {
    let file: PolicyFile =
        serde_json::from_str(text).map_err(|e| format!("{}: {e}", path.display()))?;
    for r in &file.rules {
        validate(r).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(file)
}

fn apply_overrides(
    rules: &mut [Rule],
    changes: &BTreeMap<String, Action>,
    trusted: bool,
) -> Result<(), String> {
    if changes.is_empty() {
        return Ok(());
    }
    let mut found = HashSet::new();
    for rule in rules {
        let Some(id) = &rule.id else { continue };
        let Some(action) = changes.get(id) else {
            continue;
        };
        found.insert(id.as_str());
        if trusted || (*action >= rule.action && *action != Action::Allow) {
            if rule.action != *action {
                rule.reason = format!("policy override for {id}");
            }
            rule.action = *action;
            rule.catalog = false;
        }
    }
    if let Some(id) = changes.keys().find(|id| !found.contains(id.as_str())) {
        return Err(format!("unknown rule ID `{id}`"));
    }
    Ok(())
}

fn merge(cfg: &mut Config, mut file: PolicyFile, trusted: bool) -> Result<(), String> {
    if file.extends.is_some() {
        return Err("extends is only supported in the global policy".into());
    }
    if trusted {
        // Compare against the inherited rules only. Multiple entries in the
        // same project file may intentionally have the same selector.
        cfg.rules.retain(|old| {
            if old.catalog {
                return true;
            }
            let mut replacements = file.rules.iter_mut().filter(|new| new.same_selector(old));
            let Some(new) = replacements.next() else {
                return true;
            };
            if new.id.is_none() && replacements.next().is_none() {
                new.id.clone_from(&old.id);
            }
            false
        });
        cfg.rules.extend(file.rules);
    } else {
        cfg.rules
            .extend(file.rules.into_iter().filter(|r| r.action != Action::Allow));
    }
    apply_overrides(&mut cfg.rules, &file.overrides, trusted)
}

pub fn load(cwd: &Path) -> Result<Config, String> {
    let global = parse(Path::new("global rules"), &global_text()?)?;
    let mut rules = if global.extends.is_some() {
        builtin_rules()?
    } else {
        Vec::new()
    };
    rules.extend(global.rules);
    apply_overrides(&mut rules, &global.overrides, true)?;
    let mut cfg = Config {
        mode: global.mode,
        on_deny_message: global.on_deny_message,
        rw: global.rw,
        rules,
        ..Config::default()
    };
    let directory = cwd
        .canonicalize()
        .map_err(|e| format!("{}: {e}", cwd.display()))?;
    let ancestors: Vec<_> = directory.ancestors().collect();
    for ancestor in ancestors.into_iter().rev() {
        let path = ancestor.join(".asafe.json");
        let legacy = ancestor.join(".safe.json");
        if let Some(text) = read_optional(&path)? {
            let trusted = global
                .override_projects
                .iter()
                .any(|p| p.is_absolute() && p.canonicalize().is_ok_and(|real| real == ancestor));
            merge(&mut cfg, parse(&path, &text)?, trusted)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        if let Some(text) = read_optional(&legacy)? {
            merge(&mut cfg, parse(&legacy, &text)?, false)
                .map_err(|e| format!("{}: {e}", legacy.display()))?;
        }
    }
    cfg.index()?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_has_distinct_standalone_commands_and_reachable_ids() {
        let config = defaults().unwrap();
        let mut standalone = HashSet::new();
        for rule in config.rules.iter().filter(|r| r.catalog) {
            assert_eq!(rule.action, Action::Ask);
            assert!(rule.id.is_some());
            assert!(!rule.reason.is_empty());
            let name = &rule.cmd[0];
            if rule.cmd.len() == 1 {
                standalone.insert(name.to_ascii_lowercase());
            }
            assert!(config.candidates(name).any(|r| std::ptr::eq(r, rule)));
        }
        assert!(
            standalone.len() >= 5000,
            "{} standalone names",
            standalone.len()
        );
    }
}

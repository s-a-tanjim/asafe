//! Shared path policy for the checker, hooks and sandbox.
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

pub fn expand(base: &Path, value: &str) -> PathBuf {
    if value == "~" {
        crate::check::home()
    } else if let Some(rest) = value.strip_prefix("~/") {
        crate::check::home().join(rest)
    } else {
        base.join(value)
    }
}

/// Follow links before interpreting '..', including links in paths that do
/// not exist yet. A loop or an unreadable component is an undecidable path.
pub fn resolve(path: &Path) -> io::Result<PathBuf> {
    resolve_inner(path, 0)
}

fn resolve_inner(path: &Path, depth: usize) -> io::Result<PathBuf> {
    if depth > 40 {
        return Err(io::Error::other("too many symbolic links"));
    }
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            Component::Normal(name) => {
                out.push(name);
                // Windows rejects these characters in file names, so such a
                // component cannot exist. Asking the file system would fail
                // with an invalid-name error instead of "not found".
                #[cfg(windows)]
                if name
                    .to_string_lossy()
                    .contains(['*', '?', '<', '>', '|', '"'])
                {
                    continue;
                }
                match out.symlink_metadata() {
                    Ok(meta) if meta.is_symlink() => {
                        let target = std::fs::read_link(&out)?;
                        out.pop();
                        out = resolve_inner(&out.join(target), depth + 1)?;
                    }
                    #[cfg(windows)]
                    Ok(meta)
                        if std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400
                            != 0 =>
                    {
                        out = out.canonicalize()?;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            _ => out.push(part),
        }
    }
    Ok(out)
}

/// File and directory names that hold credentials. Each entry is a glob for
/// one path component, matched without case. An entry starting with `!` is an
/// exception: a name it matches is never a secret, like a negated `.gitignore`
/// line. `rules.json` can change the list.
pub const BUILTIN_SECRETS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".docker",
    ".mozilla",
    "firefox",
    "google-chrome",
    "chromium",
    "chrome",
    "safari",
    "microsoft-edge",
    "edge",
    "microsoft edge",
    "login data",
    ".credentials.json",
    ".env",
    ".env.*",
    // A committed template with placeholder values.
    "!.env.example",
];

pub struct Secrets {
    patterns: Vec<String>,
    set: globset::GlobSet,
    exceptions: globset::GlobSet,
}

impl Secrets {
    pub fn new(patterns: Vec<String>) -> Result<Self, String> {
        let (exceptions, secrets): (Vec<_>, Vec<_>) =
            patterns.into_iter().partition(|p| p.starts_with('!'));
        let build = |list: &[String]| {
            let mut set = globset::GlobSetBuilder::new();
            for pattern in list {
                set.add(secret_glob(pattern)?);
            }
            set.build().map_err(|e| format!("secret patterns: {e}"))
        };
        Ok(Self {
            set: build(&secrets)?,
            exceptions: build(&exceptions)?,
            patterns: secrets,
        })
    }

    fn builtin() -> Self {
        Self::new(BUILTIN_SECRETS.iter().map(|&p| p.to_owned()).collect())
            .expect("valid built-in secret patterns")
    }

    /// The first pattern that matches a component of the path. An exception
    /// clears only its own component, so `~/.ssh/.env.example` stays secret.
    pub fn matching(&self, path: &Path) -> Option<&str> {
        path.components().find_map(|c| {
            let name = c.as_os_str().to_string_lossy().to_ascii_lowercase();
            // Windows opens `.env:stream`, `.env.` and `.env ` as `.env`.
            #[cfg(windows)]
            let name = name
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches([' ', '.'])
                .to_owned();
            let index = self.set.matches(&name).into_iter().min()?;
            if self.exceptions.is_match(&name) {
                return None;
            }
            Some(self.patterns[index].as_str())
        })
    }
}

/// Check one configured pattern. It must name a single path component, after
/// an optional `!` that marks an exception.
pub fn secret_glob(pattern: &str) -> Result<globset::Glob, String> {
    let name = pattern.strip_prefix('!').unwrap_or(pattern);
    if name.trim().is_empty() || name.contains(['/', '\\']) {
        return Err(format!(
            "secret pattern `{pattern}` must be a file or directory name without a path separator"
        ));
    }
    globset::GlobBuilder::new(name)
        .case_insensitive(true)
        .literal_separator(true)
        .build()
        .map_err(|e| format!("secret pattern `{pattern}`: {e}"))
}

static SECRETS: std::sync::OnceLock<Secrets> = std::sync::OnceLock::new();

/// Use the configured list for the rest of the process. Policy loading calls
/// this once; before that, and in unit tests, the built-in list applies.
pub fn install_secrets(secrets: Secrets) {
    let _ = SECRETS.set(secrets);
}

/// The secret pattern that a component of the path matches, if any.
pub fn secret_match(path: &Path) -> Option<&'static str> {
    SECRETS.get_or_init(Secrets::builtin).matching(path)
}

pub fn secret(path: &Path) -> bool {
    secret_match(path).is_some()
}

#[cfg(unix)]
pub fn single_link(file: &std::fs::File) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.nlink() == 1)
}

#[cfg(windows)]
pub fn single_link(file: &std::fs::File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks == 1 && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

/// Name of the per-directory exclusion file. It uses `.gitignore` syntax.
pub const AGENTIGNORE: &str = ".agentignore";

type Matchers =
    std::collections::HashMap<PathBuf, Option<std::sync::Arc<ignore::gitignore::Gitignore>>>;

/// Remove `.` and `..` without following links.
pub fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            _ => out.push(part),
        }
    }
    out
}

/// The parsed `.agentignore` of one directory, read once per process.
fn matcher(dir: &Path) -> io::Result<Option<std::sync::Arc<ignore::gitignore::Gitignore>>> {
    static CACHE: std::sync::Mutex<Option<Matchers>> = std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let cache = cache.get_or_insert_default();
    if let Some(found) = cache.get(dir) {
        return Ok(found.clone());
    }
    let file = dir.join(AGENTIGNORE);
    let found = match std::fs::read(&file) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let mut builder = ignore::gitignore::GitignoreBuilder::new(dir);
            // Git compares names without case on case-insensitive file systems.
            builder
                .case_insensitive(cfg!(any(windows, target_os = "macos")))
                .map_err(io::Error::other)?;
            for line in text.strip_prefix('\u{feff}').unwrap_or(&text).lines() {
                // Like Git, an invalid pattern matches nothing.
                let _ = builder.add_line(Some(file.clone()), line);
            }
            Some(std::sync::Arc::new(
                builder.build().map_err(io::Error::other)?,
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::NotADirectory => None,
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", file.display()))),
    };
    cache.insert(dir.to_path_buf(), found.clone());
    Ok(found)
}

/// Whether `.agentignore` files in the ancestors of an absolute path exclude
/// it. Patterns follow `.gitignore` rules: each file applies to its own
/// directory tree, a deeper file takes precedence, the last matching line of
/// a file decides, and nothing inside an excluded directory can be included
/// again.
pub fn agent_ignored(path: &Path) -> io::Result<bool> {
    let path = lexical(path);
    let mut matchers = Vec::new();
    for dir in path
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        if let Some(m) = matcher(dir)? {
            matchers.push((dir, m));
        }
    }
    if matchers.is_empty() {
        return Ok(false);
    }
    // Walk down from the root, as Git does, so an excluded directory hides
    // everything below it.
    for entry in path
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .skip(1)
    {
        let is_dir = entry != path || path.is_dir();
        let decision = matchers
            .iter()
            .rev()
            .filter(|(base, _)| entry.starts_with(base) && entry != *base)
            .map(|(_, m)| m.matched(entry, is_dir))
            .find(|m| !m.is_none());
        if decision.is_some_and(|m| m.is_ignore()) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn ignored(root: &Path, rel: &str) -> bool {
        agent_ignored(&root.join(rel)).unwrap()
    }

    #[test]
    fn secret_patterns_match_single_components() {
        let builtin = Secrets::builtin();
        for (path, want) in [
            ("/home/u/.ssh/id_rsa", Some(".ssh")),
            ("/p/.ENV", Some(".env")),
            ("/p/.env.local", Some(".env.*")),
            ("/p/.envrc", None),
            ("/p/.env.example", None),
            ("/p/.ENV.EXAMPLE", None),
            ("/p/.env.example.local", Some(".env.*")),
            ("/home/u/.ssh/.env.example", Some(".ssh")),
            ("/p/src/edge/x.rs", Some("edge")),
            ("/p/src/main.rs", None),
        ] {
            assert_eq!(builtin.matching(Path::new(path)), want, "{path}");
        }
        let custom = Secrets::new(vec!["*.pem".into(), ".vault-token".into()]).unwrap();
        assert_eq!(
            custom.matching(Path::new("/p/certs/Key.PEM")),
            Some("*.pem")
        );
        assert_eq!(
            custom.matching(Path::new("/home/u/.vault-token")),
            Some(".vault-token")
        );
        assert_eq!(custom.matching(Path::new("/p/src/edge/x.rs")), None);
        let custom = Secrets::new(vec!["*.pem".into(), "!public*.pem".into()]).unwrap();
        assert_eq!(custom.matching(Path::new("/p/public-ca.pem")), None);
        assert_eq!(custom.matching(Path::new("/p/server.pem")), Some("*.pem"));
        for bad in ["", "!", "a/b", "!a/b", "a\\b", "[x"] {
            assert!(secret_glob(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn agentignore_follows_gitignore_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &tmp.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("docs/private")).unwrap();
        fs::create_dir_all(root.join("src/build")).unwrap();
        fs::create_dir_all(root.join("logs")).unwrap();
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::write(root.join("logs/keep.log"), "").unwrap();
        fs::write(
            root.join(AGENTIGNORE),
            "\u{feff}# comment\n\
             *.log\n\
             !important.log\n\
             /top.txt\n\
             build/\n\
             logs/\n\
             !logs/keep.log\n\
             a/**/c\n\
             \\#hash\n\
             \\!bang\n\
             trailing\\ \n\
             docs/*.md\n",
        )
        .unwrap();
        fs::write(
            root.join("docs").join(AGENTIGNORE),
            "private/\n!readme.md\nlocal.txt\n",
        )
        .unwrap();

        // Unanchored names match at any depth; negation re-includes.
        assert!(ignored(root, "x.log"));
        assert!(ignored(root, "src/deep/x.log"));
        assert!(!ignored(root, "important.log"));
        // A leading slash anchors the pattern to the file's directory.
        assert!(ignored(root, "top.txt"));
        assert!(!ignored(root, "src/top.txt"));
        // A trailing slash matches directories only, and everything below them.
        assert!(ignored(root, "src/build"));
        assert!(ignored(root, "src/build/out.o"));
        fs::write(root.join("build"), "").unwrap();
        assert!(!ignored(root, "build"));
        // A file in an excluded directory cannot be re-included.
        assert!(ignored(root, "logs/keep.log"));
        // `**` matches any number of directories.
        assert!(ignored(root, "a/c"));
        assert!(ignored(root, "a/b/c/file"));
        // Escapes for `#`, `!` and trailing spaces.
        assert!(ignored(root, "#hash"));
        assert!(ignored(root, "!bang"));
        assert!(ignored(root, "trailing "));
        assert!(!ignored(root, "trailing"));
        // A slash in the middle anchors, and `*` does not cross directories.
        assert!(ignored(root, "docs/guide.md"));
        assert!(!ignored(root, "docs/sub/guide.md"));
        // A deeper file applies to its own tree and takes precedence.
        assert!(ignored(root, "docs/private/x"));
        assert!(ignored(root, "docs/local.txt"));
        assert!(!ignored(root, "local.txt"));
        assert!(!ignored(root, "docs/readme.md"));
        // `..` is resolved before matching, and the root itself is never excluded.
        assert!(ignored(root, "src/../x.log"));
        assert!(!ignored(root, ""));
        assert!(!ignored(root, "src/main.rs"));
    }
}

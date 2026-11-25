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

pub fn secret(path: &Path) -> bool {
    path.components().any(|c| {
        let name = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        #[cfg(windows)]
        let name = name
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '.'])
            .to_owned();
        matches!(
            name.as_str(),
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".azure"
                | ".netrc"
                | "_netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | ".docker"
                | ".mozilla"
                | "firefox"
                | "google-chrome"
                | "chromium"
                | "chrome"
                | "safari"
                | "microsoft-edge"
                | "edge"
                | "microsoft edge"
                | "login data"
                | ".credentials.json"
                | ".env"
        ) || name.starts_with(".env.")
    })
}

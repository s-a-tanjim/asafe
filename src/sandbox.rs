use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

pub fn run(
    ro: &[PathBuf],
    rw: &[PathBuf],
    no_net: bool,
    cmd: &[String],
) -> Result<ExitCode, String> {
    let home = crate::config::home()
        .canonicalize()
        .map_err(|e| format!("cannot resolve home directory: {e}"))?;
    let roots = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|p| {
                let real = p
                    .canonicalize()
                    .map_err(|e| format!("{}: {e}", p.display()))?;
                if crate::paths::secret(p)
                    || crate::paths::secret(&real)
                    || real.parent().is_none()
                    || home.starts_with(&real)
                {
                    return Err(format!(
                        "refusing broad or sensitive sandbox root {}",
                        p.display()
                    ));
                }
                Ok(real)
            })
            .collect::<Result<Vec<_>, String>>()
    };
    let ro = roots(ro)?;
    let rw = roots(rw)?;
    #[cfg(target_os = "linux")]
    return linux::run(&ro, &rw, no_net, cmd).map_err(|e| format!("Linux sandbox: {e}"));
    #[cfg(target_os = "macos")]
    return macos::run(&ro, &rw, no_net, cmd);
    #[cfg(windows)]
    return windows::run(&ro, &rw, no_net, cmd);
    #[allow(unreachable_code)]
    Err("unsupported sandbox platform".into())
}

pub(super) fn private_path(path: &Path) -> bool {
    crate::paths::secret(path) || crate::check::protected(path)
}

/// A hook running inside the sandbox needs its policy and a writable log.
/// These individual, explicit file grants never expose the config directory.
fn explicit_policy_file(path: &Path, writable: bool) -> bool {
    if !path.is_file() || crate::paths::secret(path) {
        return false;
    }
    if writable {
        let log = crate::config::config_dir().join("audit.jsonl");
        return !log.is_symlink() && log.canonicalize().is_ok_and(|p| p == path);
    }
    crate::check::protected(path)
}

/// Collect complete subtrees which contain no protected entries. An ancestor
/// of an excluded entry receives no inheritable grant.
#[cfg(any(windows, target_os = "macos"))]
fn user_grants(root: &Path, grants: &mut Vec<PathBuf>) -> std::io::Result<bool> {
    let meta = root.symlink_metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Ok(false);
        }
    }
    if private_path(root) || meta.is_symlink() {
        return Ok(false);
    }
    if !meta.is_dir() {
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::MetadataExt;
            return Ok(meta.is_file() && meta.nlink() == 1);
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
            };
            if !meta.is_file() {
                return Ok(false);
            }
            let file = std::fs::File::open(root)?;
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(info.nNumberOfLinks == 1);
        }
    }
    let mut children = Vec::new();
    let mut whole = true;
    for entry in root.read_dir()? {
        let child = entry?.path();
        if user_grants(&child, grants)? {
            children.push(child);
        } else {
            whole = false;
        }
    }
    if !whole {
        grants.extend(children);
    }
    Ok(whole)
}

#[cfg(any(windows, target_os = "macos"))]
fn eligible(roots: &[PathBuf], writable: bool) -> Result<Vec<PathBuf>, String> {
    let mut grants = Vec::new();
    for root in roots {
        if explicit_policy_file(root, writable) {
            grants.push(root.clone());
            continue;
        }
        if private_path(root) {
            return Err(format!("protected sandbox root {}", root.display()));
        }
        if user_grants(root, &mut grants).map_err(|e| e.to_string())? {
            grants.push(root.clone());
        }
    }
    Ok(grants)
}

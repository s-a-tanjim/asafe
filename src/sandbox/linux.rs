use super::private_path;
use landlock::{
    ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus,
};
use std::os::fd::AsRawFd;
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt},
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::{fs, io};

mod sockets;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const ABI: ABI = ABI::V5;

fn grant(rules: &mut RulesetCreated, path: &Path, access: BitFlags<AccessFs>) -> Result<()> {
    let fd = PathFd::new(path)?;
    let access = if path.is_dir() {
        access
    } else {
        access & AccessFs::from_file(ABI)
    };
    rules.add_rule(PathBeneath::new(fd, access))?;
    Ok(())
}

/// Return a pinned subtree if it can receive a recursive grant. Otherwise
/// install narrower grants for its eligible children. Never follow links
/// while scanning caller-controlled trees.
fn tree(
    rules: &mut RulesetCreated,
    path: &Path,
    name: &Path,
    access: BitFlags<AccessFs>,
) -> Result<Option<fs::File>> {
    if private_path(name) {
        return Ok(None);
    }
    let fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = fd.metadata()?;
    if meta.is_symlink() {
        // Link traversal is checked at its destination by Landlock.
        return Ok(Some(fd));
    }
    if !meta.is_dir() {
        return Ok((meta.is_file() && meta.nlink() == 1).then_some(fd));
    }
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    let mut whole = true;
    let mut children = Vec::new();
    for entry in fs::read_dir(&pinned)? {
        let entry = entry?;
        match tree(rules, &entry.path(), &name.join(entry.file_name()), access)? {
            Some(child) => {
                if !child.metadata()?.is_symlink() {
                    children.push(child);
                }
            }
            None => whole = false,
        }
    }
    if whole {
        return Ok(Some(fd));
    }
    for child in children {
        let rights = if child.metadata()?.is_dir() {
            access
        } else {
            access & AccessFs::from_file(ABI)
        };
        rules.add_rule(PathBeneath::new(child, rights))?;
    }
    // Directory listing is recursive. Giving this parent read-file or
    // write-file would also grant access to every excluded descendant.
    rules.add_rule(PathBeneath::new(fd, AccessFs::ReadDir))?;
    Ok(None)
}

pub fn run(ro: &[PathBuf], rw: &[PathBuf], no_net: bool, cmd: &[String]) -> Result<ExitCode> {
    let read = AccessFs::from_read(ABI);
    let all = AccessFs::from_all(ABI);
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(all)?
        .create()?;
    for path in [
        "/bin",
        "/lib",
        "/lib64",
        "/usr/bin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/share",
        "/usr/local/bin",
        "/usr/local/lib",
        "/etc/ld.so.cache",
        "/etc/localtime",
        "/etc/ssl/certs",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/dev/urandom",
        "/dev/random",
    ] {
        if Path::new(path).try_exists()? {
            grant(&mut rules, Path::new(path), read)?;
        }
    }
    for path in ["/dev/null", "/dev/zero", "/dev/tty"] {
        if Path::new(path).try_exists()? {
            grant(&mut rules, Path::new(path), all)?;
        }
    }
    let temp = tempfile::Builder::new().prefix("asafe-").tempdir()?;
    grant(&mut rules, temp.path(), all)?;
    for (root, access) in ro
        .iter()
        .map(|p| (p, read))
        .chain(rw.iter().map(|p| (p, all)))
    {
        if super::explicit_policy_file(root, access == all) {
            grant(&mut rules, root, access)?;
            continue;
        }
        if private_path(root) {
            return Err(format!("protected sandbox root {}", root.display()).into());
        }
        if let Some(fd) = tree(&mut rules, root, root, access)? {
            let rights = if fd.metadata()?.is_dir() {
                access
            } else {
                access & AccessFs::from_file(ABI)
            };
            rules = rules.add_rule(PathBeneath::new(fd, rights))?;
        }
    }

    // Only the child enters confinement, so the parent can remove TMPDIR.
    let mut child = Command::new(&cmd[0]);
    child.args(&cmd[1..]).env("TMPDIR", temp.path());
    let filter = sockets::filter(no_net)?;
    let mut rules = Some(rules);
    unsafe {
        child.pre_exec(move || {
            // Preserve the standard streams and close other inherited handles on exec.
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            let status = rules
                .take()
                .unwrap()
                .restrict_self()
                .map_err(io::Error::other)?;
            if status.ruleset != RulesetStatus::FullyEnforced {
                return Err(io::Error::other("Landlock unavailable"));
            }
            sockets::install(&filter)
        });
    }
    let status = child.status()?;
    use std::os::unix::process::ExitStatusExt;
    Ok(ExitCode::from(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)) as u8,
    ))
}

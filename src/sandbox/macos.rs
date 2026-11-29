use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

pub fn run(
    ro: &[PathBuf],
    rw: &[PathBuf],
    no_net: bool,
    cmd: &[String],
) -> Result<ExitCode, String> {
    let temp = tempfile::Builder::new()
        .prefix("asafe-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let mut profile = String::from(
        r#"(version 1)
(deny default)
(allow process-fork process-exec sysctl-read file-read-metadata)
(allow signal (target self))
; dyld opens the root directory while locating the shared cache at startup.
(allow file-read-data (literal "/"))
(allow file-read* file-map-executable
    (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share")
    (subpath "/usr/bin") (subpath "/usr/libexec") (subpath "/bin") (subpath "/sbin")
    (subpath "/private/var/db/dyld") (literal "/dev/urandom") (literal "/dev/random"))
(allow file-read* file-write-data (literal "/dev/null") (literal "/dev/tty"))
"#,
    );
    if !no_net {
        profile.push_str("(allow network-outbound (remote tcp) (remote udp))\n");
        profile.push_str("(allow network-bind network-inbound (local tcp) (local udp))\n");
    }
    let mut command = Command::new("/usr/bin/sandbox-exec");
    let mut writable = super::eligible(rw, true)?;
    writable.push(temp.path().canonicalize().map_err(|e| e.to_string())?);
    let grants = super::eligible(ro, false)?
        .into_iter()
        .map(|p| (p, ""))
        .chain(writable.into_iter().map(|p| (p, " file-write*")));
    for (index, (path, write)) in grants.enumerate() {
        let name = format!("ASAFE_PATH_{index}");
        let mut parameter = std::ffi::OsString::from(format!("{name}="));
        parameter.push(&path);
        command.arg("-D").arg(parameter);
        profile.push_str(&format!(
            "(allow file-read* file-map-executable{write} (subpath (param \"{name}\")))\n"
        ));
    }
    // Seatbelt governs future opens. Drop inherited descriptors on exec so
    // a previously opened file or socket cannot carry additional authority.
    let mut inherited = Vec::new();
    for entry in std::fs::read_dir("/dev/fd").map_err(|e| e.to_string())? {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        if let Ok(fd) = name.to_string_lossy().parse::<i32>()
            && fd > 2
        {
            inherited.push(fd);
        }
    }
    unsafe {
        command.pre_exec(move || {
            for &fd in &inherited {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EBADF) {
                        return Err(error);
                    }
                }
            }
            Ok(())
        });
    }
    let status = command
        .arg("-p")
        .arg(profile)
        .arg("--")
        .args(cmd)
        .env("TMPDIR", temp.path())
        .status()
        .map_err(|e| format!("sandbox-exec: {e}"))?;
    Ok(ExitCode::from(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)) as u8,
    ))
}

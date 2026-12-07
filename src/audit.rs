use crate::check::{Action, Checker};
use serde::Deserialize;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ACTIVE: &str = "audit.jsonl";
pub const ARCHIVE: &str = "audit.jsonl.1";

#[derive(Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum Level {
    #[default]
    Info,
    Warn,
    Error,
    Off,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    max_bytes: NonZeroU64,
    level: Level,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_bytes: NonZeroU64::new(10 * 1024 * 1024).unwrap(),
            level: Level::Info,
        }
    }
}

impl AuditConfig {
    pub fn record(
        &self,
        cwd: &Path,
        source: &str,
        check: &Checker<'_>,
        effective: Action,
    ) -> io::Result<()> {
        let include = match self.level {
            Level::Info => true,
            Level::Warn => check.action >= Action::Ask,
            Level::Error => check.action == Action::Deny,
            Level::Off => false,
        };
        if !include {
            return Ok(());
        }
        let entry = serde_json::json!({
            "time": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            "cwd": cwd, "source": source, "verdict": check.action, "effective": effective, "rules": check.matched,
        });
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        append(&crate::config::config_dir(), self.max_bytes.get(), &line)
    }
}

// Both files keep their identity so waiting processes and file-scoped sandbox
// grants still refer to the current log after rotation.
fn append(dir: &Path, max_bytes: u64, line: &[u8]) -> io::Result<()> {
    let size = line.len() as u64;
    if size > max_bytes {
        return Err(io::Error::other(format!(
            "audit record needs {size} bytes, exceeding audit.max_bytes ({max_bytes})"
        )));
    }
    std::fs::create_dir_all(dir)?;
    let mut log = open_log(&dir.join(ACTIVE))?;
    log.lock()?;
    let len = log.seek(SeekFrom::End(0))?;
    let start = if len > max_bytes - size {
        // A legacy log or a reduced limit may leave more than one file's
        // worth of history. Keep only complete records from its newest tail.
        let mut archive = open_log(&dir.join(ARCHIVE))?;
        let mut reader = BufReader::new(&mut log);
        if len > max_bytes {
            reader.seek(SeekFrom::Start(len - max_bytes - 1))?;
            reader.skip_until(b'\n')?;
        } else {
            reader.rewind()?;
        }
        archive.set_len(0)?;
        io::copy(&mut reader, &mut archive)?;
        archive.sync_data()?;
        log.set_len(0)?;
        log.rewind()?;
        0
    } else {
        len
    };
    if let Err(e) = log.write_all(line) {
        log.set_len(start)?;
        return Err(e);
    }
    Ok(())
}

fn open_log(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() || !crate::paths::single_link(&file)? {
        return Err(io::Error::other(format!(
            "expected a regular audit file with one link at {}",
            path.display()
        )));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::Barrier, thread};

    #[test]
    fn concurrent_writers_rotate_at_the_exact_boundary() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let barrier = Barrier::new(8);
        thread::scope(|scope| {
            for id in 0..8 {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    append(dir, 8, format!("{id}\n").as_bytes()).unwrap();
                });
            }
        });
        let active = fs::read_to_string(dir.join(ACTIVE)).unwrap();
        let archive = fs::read_to_string(dir.join(ARCHIVE)).unwrap();
        assert_eq!((active.len(), archive.len()), (8, 8));
        let mut lines: Vec<_> = active.lines().chain(archive.lines()).collect();
        lines.sort_unstable();
        assert_eq!(lines, ["0", "1", "2", "3", "4", "5", "6", "7"]);
    }

    #[test]
    fn rotation_bounds_legacy_logs_and_preserves_input_on_failure() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let active = dir.join(ACTIVE);
        let archive = dir.join(ARCHIVE);
        fs::write(&active, b"10000\n200\n3\n4\n").unwrap();
        fs::create_dir(&archive).unwrap();
        assert!(append(dir, 5, b"5\n").is_err());
        assert_eq!(fs::read(&active).unwrap(), b"10000\n200\n3\n4\n");
        fs::remove_dir(&archive).unwrap();
        append(dir, 5, b"5\n").unwrap();
        assert_eq!(fs::read(&archive).unwrap(), b"3\n4\n");
        assert_eq!(fs::read(&active).unwrap(), b"5\n");
        assert!(append(dir, 5, b"12345\n").is_err());
        assert_eq!(fs::read(&active).unwrap(), b"5\n");
        append(dir, 5, b"60\n").unwrap();
        append(dir, 5, b"7\n").unwrap();
        assert_eq!(fs::read(&archive).unwrap(), b"5\n60\n");
    }
}

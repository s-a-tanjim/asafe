//! Dialect selection for command text. Direct process arguments have no shell.
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    Bash,
    PowerShell,
    Cmd,
}

pub fn simple_word(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|ch| ch.is_alphanumeric() || "-_./\\:+~=".contains(ch))
}

/// cmd /s /c strips the outer quotes and interprets the enclosed source as-is.
/// Applying C runtime argument escaping to the source would change inner quotes.
#[cfg(any(windows, test))]
pub fn cmd_tail(argv: &[String]) -> Option<String> {
    let (program, args) = argv.split_first()?;
    let name = program.rsplit(['/', '\\']).next()?;
    if !name.eq_ignore_ascii_case("cmd") && !name.eq_ignore_ascii_case("cmd.exe") {
        return None;
    }
    let stop = args.iter().position(|arg| arg.eq_ignore_ascii_case("/c"))?;
    let (options, source) = args.split_at(stop);
    if !options.iter().all(|arg| {
        ["/d", "/s", "/q"]
            .iter()
            .any(|opt| arg.eq_ignore_ascii_case(opt))
    }) {
        return None;
    }
    let source = &source[1..];
    if source.is_empty() || (source.len() > 1 && !source.iter().all(|arg| simple_word(arg))) {
        return None;
    }
    let mut tail = String::new();
    for option in options.iter().filter(|arg| !arg.eq_ignore_ascii_case("/s")) {
        tail.push_str(option);
        tail.push(' ');
    }
    Some(format!("{tail}/s /c \"{}\"", source.join(" ")))
}

impl Dialect {
    pub fn platform() -> Self {
        if cfg!(windows) {
            Self::PowerShell
        } else {
            Self::Bash
        }
    }

    pub fn parse(name: &str) -> Result<Self, String> {
        match name.to_ascii_lowercase().as_str() {
            "bash" | "sh" => Ok(Self::Bash),
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => Ok(Self::PowerShell),
            "cmd" | "cmd.exe" => Ok(Self::Cmd),
            _ => Err(format!(
                "unknown shell `{name}` (expected bash, powershell or cmd)"
            )),
        }
    }

    pub fn for_file(path: &Path) -> Self {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "ps1" | "psm1" | "psd1" => Self::PowerShell,
            "bat" | "cmd" => Self::Cmd,
            "sh" | "bash" => Self::Bash,
            _ => Self::platform(),
        }
    }

    pub fn read_script(self, path: &Path) -> Result<String, String> {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if self == Self::PowerShell
            && (bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]))
        {
            let little = bytes[0] == 0xff;
            let (pairs, remainder) = bytes[2..].as_chunks::<2>();
            if !remainder.is_empty() {
                return Err("truncated UTF-16 script".into());
            }
            let decode = if little {
                u16::from_le_bytes
            } else {
                u16::from_be_bytes
            };
            let units: Vec<_> = pairs.iter().copied().map(decode).collect();
            return String::from_utf16(&units).map_err(|e| e.to_string());
        }
        String::from_utf8(bytes)
            .map(|s| s.strip_prefix('\u{feff}').map(str::to_owned).unwrap_or(s))
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cmd_keeps_quoted_source() {
        let argv = [
            "cmd.exe",
            "/D",
            "/s",
            "/C",
            r#"type "release notes.txt" & echo done"#,
        ]
        .map(String::from);
        assert_eq!(
            super::cmd_tail(&argv).as_deref(),
            Some(r#"/D /s /c "type "release notes.txt" & echo done""#)
        );
    }
}

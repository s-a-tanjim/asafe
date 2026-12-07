//! Check the literal portions of PowerShell and batch trees. Both grammars also
//! describe syntax used for highlighting. Only explicitly handled forms can
//! produce an automatic allow.
use super::{Action, Checker, Dialect};
use crate::shell::simple_word;
use std::borrow::Cow;
use tree_sitter::Node;

pub(super) fn interpreter(name: &str) -> Option<Dialect> {
    match name
        .rsplit(['/', '\\'])
        .next()?
        .to_ascii_lowercase()
        .as_str()
    {
        "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe" => Some(Dialect::PowerShell),
        "cmd" | "cmd.exe" => Some(Dialect::Cmd),
        _ => None,
    }
}

pub(super) fn invocation(c: &mut Checker, shell: Dialect, args: &[Option<String>]) {
    let mut skip_startup = false;
    for (i, arg) in args.iter().enumerate() {
        let Some(arg) = arg else { break };
        match (shell, arg.to_ascii_lowercase().as_str()) {
            (Dialect::PowerShell, "-noprofile") | (Dialect::Cmd, "/d") => skip_startup = true,
            (Dialect::PowerShell, "-nologo" | "-noninteractive") | (Dialect::Cmd, "/q" | "/s") => {}
            (Dialect::PowerShell, "-file" | "-f") => {
                return c.flag(
                    Action::Deny,
                    "a mutable PowerShell file cannot be approved by filename".into(),
                );
            }
            (Dialect::PowerShell, "-command" | "-c") | (Dialect::Cmd, "/c") => {
                if !skip_startup {
                    c.flag(
                        Action::Ask,
                        "shell startup configuration may execute (use -NoProfile or cmd /d)".into(),
                    );
                }
                let tail = &args[i + 1..];
                if let [Some(src)] = tail
                    && !src.is_empty()
                    && src != "-"
                {
                    c.check_script(shell, src);
                    return;
                }
                if tail.len() > 1 && tail.iter().all(|a| a.as_deref().is_some_and(simple_word)) {
                    let src = tail
                        .iter()
                        .flatten()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    c.check_script(shell, &src);
                    return;
                }
                break;
            }
            _ => break,
        }
    }
    c.flag(
        Action::Ask,
        "shell invocation has interactive, computed or unsupported arguments".into(),
    );
}

pub(crate) fn command_name(shell: Option<Dialect>, name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if shell == Some(Dialect::PowerShell) {
        let alias = match lower.as_str() {
            "cat" | "gc" | "type" => "get-content",
            "ls" | "dir" | "gci" => "get-childitem",
            "pwd" | "gl" => "get-location",
            "cd" | "chdir" | "sl" => "set-location",
            "pushd" => "push-location",
            "popd" => "pop-location",
            "echo" => "write-output",
            "select" => "select-object",
            "rm" | "del" | "erase" | "rd" | "ri" | "rmdir" => "remove-item",
            "sc" => "set-content",
            "ac" => "add-content",
            "cp" | "copy" | "cpi" => "copy-item",
            "mv" | "move" | "mi" => "move-item",
            _ => &lower,
        };
        return alias.to_owned();
    }
    lower
}

/// Apply Windows path separators when checking Windows source on a Unix host.
/// A Windows drive root cannot be considered relative to a Unix checkout.
pub(super) fn policy_path(p: &str, shell: Option<Dialect>) -> Cow<'_, str> {
    if !matches!(shell, Some(Dialect::Cmd | Dialect::PowerShell)) {
        return Cow::Borrowed(p);
    }
    let path = p.replace('\\', "/");
    if !cfg!(windows) && path.as_bytes().get(1) == Some(&b':') {
        return Cow::Owned(format!("/{path}"));
    }
    Cow::Owned(path)
}

pub(super) fn check_arguments(c: &mut Checker, name: &str, args: &[Option<String>]) {
    if matches!(
        name,
        "cd" | "chdir" | "pushd" | "popd" | "set-location" | "push-location" | "pop-location"
    ) && (!args.is_empty()
        || matches!(
            name,
            "pop-location" | "popd" | "set-location" | "push-location"
        ))
    {
        c.cwd_known = false;
        c.flag(
            Action::Ask,
            "command can change the working directory".into(),
        );
    }
    for arg in args.iter().flatten() {
        check_namespace(c, arg);
    }
}

fn check_namespace(c: &mut Checker, arg: &str) {
    if special_path(arg) {
        c.flag(
            Action::Ask,
            "provider, device or ambiguous Windows path requires review".into(),
        );
    }
}

pub(super) fn special_path(arg: &str) -> bool {
    let path = arg.replace('\\', "/");
    let drive = path.as_bytes().get(1) == Some(&b':') && path.as_bytes()[0].is_ascii_alphabetic();
    path.starts_with("//")
        || (path.contains(':')
            && !(drive && path[2..].starts_with('/') && !path[2..].contains(':')))
        || path.split('/').any(|component| {
            let base = component
                .split('.')
                .next()
                .unwrap_or("")
                .to_ascii_uppercase();
            (component != "." && component != ".." && component.ends_with([' ', '.']))
                || matches!(
                    base.as_str(),
                    "CON" | "CONIN$" | "CONOUT$" | "NUL" | "AUX" | "PRN"
                )
                || base
                    .strip_prefix("COM")
                    .or_else(|| base.strip_prefix("LPT"))
                    .is_some_and(|number| {
                        matches!(number.as_bytes(), [b'0'..=b'9'])
                            || matches!(number, "¹" | "²" | "³")
                    })
        })
}

fn literal(text: &str, shell: Dialect) -> Option<String> {
    let word = if shell == Dialect::PowerShell
        && text.starts_with('\'')
        && text.ends_with('\'')
        && text.len() >= 2
    {
        let body = &text[1..text.len() - 1];
        if body.replace("''", "").contains('\'') {
            return None;
        }
        body.replace("''", "'")
    } else if text.starts_with('"') && text.ends_with('"') && text.len() >= 2 {
        let body = &text[1..text.len() - 1];
        if body.contains('"')
            || (shell == Dialect::PowerShell && body.contains(['$', '`']))
            || (shell == Dialect::Cmd && body.contains(['%', '!', '^']))
        {
            return None;
        }
        body.to_owned()
    } else if simple_word(text) {
        text.to_owned()
    } else {
        return None;
    };
    if word.contains(['*', '?', '[', ']', '\r', '\n', '\0']) {
        return None;
    }
    Some(word)
}

fn computed_path(c: &mut Checker, text: &str) {
    let path = text.trim_matches(['"', '\'']).replace('\\', "/");
    if crate::paths::secret(std::path::Path::new(&path)) {
        c.flag_file(
            Action::Deny,
            "computed argument contains a secret path".into(),
        );
    }
}

// The batch grammar ends redirect_target at whitespace even inside quotes.
// Preserve byte offsets for slicing the original source when evaluating nodes.
fn batch_input(c: &mut Checker, src: &str) -> String {
    let mut quoted = false;
    src.chars()
        .map(|ch| {
            match ch {
                '"' => quoted = !quoted,
                '\n' if quoted => {
                    c.flag(Action::Ask, "unclosed batch quote requires review".into());
                    quoted = false;
                }
                '^' => c.flag(Action::Ask, "batch caret escaping requires review".into()),
                ' ' | '\t' if quoted => return '_',
                _ => {}
            }
            ch
        })
        .collect()
}

pub(super) fn check(c: &mut Checker, shell: Dialect, input: &str) {
    if input.trim().is_empty() {
        return;
    }
    if input.chars().any(|ch| {
        (ch.is_control() && !matches!(ch, '\t' | '\r' | '\n'))
            || matches!(ch, '‘' | '’' | '“' | '”')
    }) || input.replace("\r\n", "\n").contains('\r')
    {
        c.flag(
            Action::Ask,
            "nonstandard quoting or control character in shell input".into(),
        );
    }
    let language = match shell {
        Dialect::PowerShell => tree_sitter_powershell::LANGUAGE,
        Dialect::Cmd => tree_sitter_batch::LANGUAGE,
        Dialect::Bash => unreachable!(),
    };
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&language.into())
        .expect("Windows shell grammar");
    // The batch grammar requires the final physical line to be terminated.
    let src = format!("{input}\n");
    let batch;
    let parse_src = if shell == Dialect::Cmd {
        batch = batch_input(c, &src);
        batch.as_str()
    } else {
        &src
    };
    let Some(tree) = parser.parse(parse_src, None) else {
        return c.flag(Action::Ask, "could not parse shell input".into());
    };
    let root = tree.root_node();
    if root.has_error() {
        c.flag(Action::Ask, "could not fully parse shell input".into());
    }
    let mut pending = vec![root];
    while let Some(n) = pending.pop() {
        match n.kind() {
            "pipeline_chain" => {
                for stage in n.named_children(&mut n.walk()).skip(1) {
                    let name = stage
                        .child_by_field_name("command_name")
                        .map(|name| command_name(Some(shell), &src[name.byte_range()]));
                    if !matches!(
                        name.as_deref(),
                        Some("select-object" | "write-output" | "write-host")
                    ) {
                        c.flag(
                            Action::Ask,
                            "pipeline supplies computed input to a command".into(),
                        );
                    }
                }
            }
            "program" | "statement_list" | "pipeline" | "command_sep" | "cond_exec"
            | "redirect_stmt" | "pipe_stmt" | "parenthesized" => {}
            "pipeline_chain_tail" | "empty_statement" => continue,
            "cmd" | "command" => {
                check_command(c, shell, n, &src);
                // Descend into computed arguments to find nested commands and redirects.
                pending.extend(nested(n));
                continue;
            }
            "redirection" => {
                redirect(c, shell, n, &src);
                pending.extend(nested(n));
                continue;
            }
            "echo_off" => {
                let arg = src[n.byte_range()]
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                c.argv_in(Some(shell), vec![Some("echo".into()), Some(arg)]);
                continue;
            }
            "comment" => {
                let text = &src[n.byte_range()];
                let safe = match shell {
                    Dialect::Cmd => {
                        text.trim_start_matches('@')
                            .split_whitespace()
                            .next()
                            .is_some_and(|s| s.eq_ignore_ascii_case("rem"))
                            && !text.contains(['%', '!', '^', '&', '|', '>', '<', '(', ')'])
                    }
                    _ => !text.to_ascii_lowercase().starts_with("#requires"),
                };
                if !safe {
                    c.flag(
                        Action::Ask,
                        "shell directive or nonliteral comment requires review".into(),
                    );
                }
                continue;
            }
            _ => c.flag(
                Action::Ask,
                format!("shell construct `{}` requires review", n.kind()),
            ),
        }
        let mut cursor = n.walk();
        let offset = pending.len();
        pending.extend(n.named_children(&mut cursor));
        pending[offset..].reverse();
    }
}

/// Return the first executable nodes beneath a command, without treating its
/// argument wrappers as independent statements.
fn nested(n: Node) -> Vec<Node> {
    let mut stack: Vec<_> = n.named_children(&mut n.walk()).collect();
    let mut result = Vec::new();
    while let Some(child) = stack.pop() {
        if matches!(child.kind(), "cmd" | "command" | "redirection") {
            result.push(child);
        } else {
            stack.extend(child.named_children(&mut child.walk()));
        }
    }
    result
}

fn check_command(c: &mut Checker, shell: Dialect, n: Node, src: &str) {
    let (name, args) = match shell {
        Dialect::Cmd => (n.named_child(0), n.named_child(1)),
        _ => (
            n.child_by_field_name("command_name"),
            n.child_by_field_name("command_elements"),
        ),
    };
    let Some(name) = name else {
        return c.flag(Action::Ask, "missing command name".into());
    };
    if shell == Dialect::Cmd && name.kind() != "command_name" {
        c.flag(
            Action::Ask,
            "quoted or computed command name requires review".into(),
        );
    }
    if shell == Dialect::PowerShell && n.named_child(0) != Some(name) {
        c.flag(
            Action::Ask,
            "explicit invocation or dot sourcing requires review".into(),
        );
    }
    let mut argv = vec![literal(&src[name.byte_range()], shell)];
    if let Some(args) = args {
        let mut end = name.end_byte();
        for element in args.children(&mut args.walk()) {
            let text = &src[element.byte_range()];
            match element.kind() {
                "command_argument_sep" if text.trim().is_empty() => continue,
                "redirection" => {
                    end = element.end_byte();
                    continue;
                }
                "comment" if shell == Dialect::PowerShell && text.starts_with('#') => continue,
                "command_parameter"
                | "generic_token"
                | "array_literal_expression"
                | "string"
                | "command_option"
                | "argument_value" => {}
                _ => {
                    computed_path(c, text);
                    argv.push(None);
                    continue;
                }
            }
            if end == element.start_byte() {
                c.flag(
                    Action::Ask,
                    "joined argument fragments require review".into(),
                );
            }
            end = element.end_byte();
            let value = literal(text, shell);
            if value.is_none() {
                computed_path(c, text);
            }
            argv.push(value);
        }
    }
    if argv.iter().any(Option::is_none) {
        c.flag(Action::Ask, "computed or unsupported shell argument".into());
    }
    c.argv_in(Some(shell), argv);
}

fn redirect(c: &mut Checker, shell: Dialect, n: Node, src: &str) {
    let mut input = false;
    for ch in n.named_children(&mut n.walk()) {
        let text = src[ch.byte_range()].trim();
        match ch.kind() {
            "redirect_op" | "file_redirection_operator" => input = text.ends_with('<'),
            "fd_redirect" | "merging_redirection_operator" if !text.contains(['%', '!']) => {}
            "redirect_target" | "redirected_file_name" => {
                if shell == Dialect::PowerShell && !input && text.eq_ignore_ascii_case("$null") {
                    continue;
                }
                if let Some(p) = literal(text, shell) {
                    if shell == Dialect::Cmd && p.eq_ignore_ascii_case("nul") {
                        continue;
                    }
                    check_namespace(c, &p);
                    let path = policy_path(&p, Some(shell));
                    if input {
                        c.check_path(&path, false);
                    } else {
                        c.write_target(&path);
                    }
                } else {
                    computed_path(c, text);
                    c.flag(
                        Action::Ask,
                        "computed or unsupported redirect target".into(),
                    );
                }
            }
            _ => c.flag(Action::Ask, "unsupported shell redirect".into()),
        }
    }
}

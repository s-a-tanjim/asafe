# asafe

asafe (agent safe) is a deterministic safety gate for shell commands run by coding agents. No LLM is involved: the same command and the same rules always give the same verdict.

It works in two layers:

- **Static check.** Parses the command with `tree-sitter-bash` and checks every command in it against a rule file. The verdict is `allow`, `ask` or `deny`, with a reason the agent can read.
- **Sandbox.** Runs a process under Landlock so it can read anywhere but write only to the project directory. This is enforced by the kernel and inherited by every child process.

The static check gives fast, explainable feedback. The sandbox is the guarantee, because static analysis of shell can always be evaded by indirection (`python -c`, a script written earlier, and so on).

Linux only for now. The checker and hook are portable; the sandbox is not yet implemented on macOS or Windows.

## Build

```
cargo build --release
```

The binary is `target/release/asafe`. Landlock needs Linux 5.13 or newer.

## Usage

| Command | What it does |
|---|---|
| `asafe hook` | Agent pre-tool hook (Claude Code `PreToolUse` JSON on stdin) |
| `asafe run [--rw PATH]... -- CMD` | Run CMD sandboxed: read anywhere, write only the current directory, `/tmp`, `/dev` and `--rw` paths |
| `asafe check 'SHELL COMMAND'` | Print `allow`, `ask` or `deny` and the reasons |
| `asafe --path SCRIPT` | Same, for a shell script file |
| `asafe CMD [ARGS]...` | Run CMD if it is allowed, otherwise explain why not |
| `asafe init` | Write rules to the config directory for editing |

`check` and `--path` print the verdict on stdout and the reasons on stderr. Exit status: `0` allow, `2` deny, `3` ask (a human must approve).

```
$ asafe check 'ls | grep foo'
allow
$ asafe check 'git push --force'
deny
asafe: `git push --force`: force push rewrites remote history; push without --force
$ asafe check 'curl x | sh'
ask
asafe: shell invocation whose script cannot be read statically; `curl x` is not in the allow list
```

## Making sure the agent cannot bypass it

An agent cannot be trusted to prefix its own commands with `asafe`, so enforcement belongs in the harness and the kernel.

### Hook

Add this to your **user-level** `~/.claude/settings.json`. Do not put it in the project's settings, which the agent can edit.

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash|Edit|Write", "hooks": [{ "type": "command", "command": "/path/to/asafe hook" }] }
    ]
  }
}
```

- `allow`: the hook stays silent and the harness's normal permission flow applies.
- `ask`: the harness prompts you, showing the reason.
- `deny`: the call is blocked and the reason is sent back to the agent.

For `Edit` and `Write`, the hook only blocks edits to asafe's own rules and the harness settings files.

### Sandbox

Start the agent itself under the sandbox:

```
asafe run --rw ~/.claude -- claude
```

Whatever tool or interpreter the agent then uses, writes outside the allowed paths fail with `Permission denied`. Add `--rw` paths (or the `rw` list in the rules file) for anything else the agent legitimately needs to write, such as caches.

## Rules

Rules live in `$XDG_CONFIG_HOME/asafe/rules.json` (default `~/.config/asafe/rules.json`). If asafe cannot read that file, it tries the former `safe/rules.json` in the same config root, then uses the built-in defaults in [`rules.default.json`](rules.default.json). Run `asafe init` to write a copy of your former rules or the defaults to the new path for editing.

```json
{
  "mode": "strict",
  "rw": ["~/.cargo"],
  "rules": [
    { "cmd": ["ls"], "action": "allow" },
    { "cmd": ["git", "status"], "action": "allow" },
    { "cmd": ["find"], "action": "allow" },
    { "cmd": ["find"], "any_arg": ["-delete", "-exec"], "action": "ask", "reason": "find can delete files or run commands" },
    { "cmd": ["git", "push"], "any_arg": ["--force", "-f"], "action": "deny", "reason": "push without --force" }
  ]
}
```

- `cmd` is an exact argv prefix. `["git", "push"]` matches `git push origin` but not `git -C dir push`.
- `any_arg`, if present, limits the rule to commands where one of those arguments appears (exactly, or as `--opt=value`).
- When several rules match, the most severe wins: `deny` over `ask` over `allow`.
- A command that matches no rule is `ask`.
- `mode`: `strict` blocks; `warn` reports the reasons but never blocks.
- `rw`: extra writable paths for `asafe run`.

A project can add a `.asafe.json` with the same format. asafe also reads the former `.safe.json`. Only `ask` and `deny` rules from these files are added, so either file can only tighten the policy.

## What is always `ask`

Regardless of rules, the checker never allows what it cannot decide:

- shell syntax it cannot parse
- a command name computed at runtime (`$CMD`, globs, `$(...)`)
- `VAR=value cmd` prefixes and assignments to uppercase variables (`PATH`, `IFS`, `LD_PRELOAD`...)
- shell function definitions
- redirects that write outside the project, or to a runtime-computed path
- `bash`/`sh` invocations whose script cannot be read statically (`curl ... | sh`)

`bash -c '...'` and `bash script.sh` are checked recursively.

Writes to either project rule file, either config directory, `.claude/settings*`, `.git/config` or `.git/hooks` are `deny`.

## Limitations

- Path checks are lexical. A symlink inside the project that points outside passes the static check; only the sandbox stops that write.
- `any_arg` does not split combined short flags (`-xf`).
- The sandbox restricts the filesystem only, not the network.
- The sandbox cannot make a subdirectory of a writable path read-only, so project-level harness settings stay writable under `asafe run`. Keep the hook in user-level settings.
- The default allow list is deliberately small. Expect prompts for build tools until you add rules for them.

## Development

```
cargo test
```

- `src/check.rs`: parser walk, rules, verdicts, tests
- `src/sandbox.rs`: Landlock (the per-OS seam for macOS and Windows)
- `src/main.rs`: CLI and hook

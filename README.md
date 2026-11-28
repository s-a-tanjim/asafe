# asafe (Agent Safe)
asafe is a deterministic safety gate for the commands a coding agent runs. It parses each command and matches it against fixed rules, so the same command always gets the same answer: `allow`, `ask` or `deny`. No model decides the verdict, and `asafe explain` shows the rule behind it.

It has two parts:

- **Checker**: reads Bash, PowerShell and Command Prompt commands before they run, and blocks the ones that touch secrets, leave the project or change the agent's own guard rails.
- **Sandbox**: `asafe run` restricts the files and network a program can reach, for code the checker cannot read, such as scripts, tests and builds.

## Install

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/s-a-tanjim/asafe/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/s-a-tanjim/asafe/main/install.ps1 | iex
```

The script puts `asafe` in `~/.local/bin` (`%LOCALAPPDATA%\asafe` on Windows). Set `ASAFE_INSTALL_DIR` to change that. On Linux and macOS it builds with `cargo` when there is no release binary for your platform.

To build from source instead, you need stable Rust and a C compiler:

```sh
cargo install --locked --git https://github.com/s-a-tanjim/asafe
```

Then create the default rules:

```sh
asafe init
```

## Use

```sh
asafe check 'git status'          # allow
asafe check 'cat .env'            # deny
asafe explain 'docker compose up' # ask, with the rule behind it
asafe --path build.sh             # check a script file
asafe git status                  # run the command only if it is allowed
asafe run --no-net -- make test   # run anything inside the sandbox
```

Exit codes are 0 for allow, 2 for deny and 3 for ask.

## Hook it into your agent

Use the absolute path of the binary in every config below. `command -v asafe` prints it.

### Claude Code

Add to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": ".*",
      "hooks": [{ "type": "command", "command": "/absolute/path/to/asafe hook", "onFailure": "block" }]
    }]
  }
}
```

### Gemini CLI

Add to `~/.gemini/settings.json`:

```json
{
  "hooks": {
    "BeforeTool": [{
      "matcher": ".*",
      "hooks": [{ "type": "command", "command": "/absolute/path/to/asafe hook" }]
    }]
  }
}
```

Gemini has no "ask" answer, so an `ask` verdict blocks the call with a reason.

### Codex CLI

Add to `~/.codex/hooks.json`. Codex asks you to trust a new hook before it runs.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash|apply_patch",
      "hooks": [{ "type": "command", "command": "/absolute/path/to/asafe hook --no-ask" }]
    }]
  }
}
```

Codex runs the command when a hook answers "ask", so `--no-ask` turns every `ask` verdict into a deny.

### Cursor

Add to `~/.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{ "command": "/absolute/path/to/asafe hook", "failClosed": true }],
    "beforeReadFile": [{ "command": "/absolute/path/to/asafe hook", "failClosed": true }]
  }
}
```

### GitHub Copilot CLI

Save as `~/.copilot/hooks/asafe.json`:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{
      "type": "command",
      "bash": "/absolute/path/to/asafe hook",
      "powershell": "C:\\absolute\\path\\to\\asafe.exe hook"
    }]
  }
}
```

### What each hook checks

| Agent | Checked |
|---|---|
| Claude Code | Shell commands, file reads and edits, notebook edits, MCP tools |
| Gemini CLI | Shell commands, file reads and edits, MCP tools |
| Codex CLI | Shell commands and the files named in a patch |
| Cursor | Shell commands and file reads |
| Copilot CLI | Shell commands, file views and edits |

A tool asafe does not recognize gets an `ask` verdict.

## Rules

`asafe init` writes `~/.asafe/rules.json` (`%APPDATA%\asafe\rules.json` on Windows). Change a built-in rule by the ID that `asafe explain` prints:

```json
{
  "extends": "builtin",
  "overrides": {
    "catalog.shared.docker/compose/up": "deny"
  }
}
```

A project can tighten the policy with its own `.asafe.json`. Unknown commands always ask.

## Sandbox

```sh
asafe run --no-net -- sh -c 'make test'
asafe run --ro ~/toolchain --rw ~/build-cache -- ./build.sh
```

The program can read and write the current directory, plus the paths you grant with `--ro` and `--rw`. `--no-net` turns off the network. It uses Landlock and seccomp on Linux, Seatbelt on macOS and AppContainer on Windows.

## More

The [reference](docs/reference.md) covers Windows shells, rule selectors, project overrides, the audit log, sandbox details and the catalogue sources.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Pushing a `v*` tag builds the release binaries that the install script downloads.

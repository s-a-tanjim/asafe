# asafe (Agent Safe)
asafe is a deterministic safety gate for the commands a coding agent runs. It parses each command and matches it against fixed rules, so the same command always gets the same answer: `allow`, `ask` or `deny`. No model decides the verdict, and `asafe explain` shows the rule behind it.

It has two parts:

- **Checker**: reads Bash, PowerShell and Command Prompt commands before they run, and blocks the ones that touch secrets, leave the project or change the agent's own guard rails.
- **Sandbox**: `asafe run` restricts the files and network a program can reach, for code the checker cannot read, such as scripts, tests and builds.

## Install or update

Run the command for your platform to install `asafe`. To update, rerun the same command. The installer downloads the latest release binary and replaces the copy in the install directory.

**Linux and macOS**

```sh
curl -fsSL https://raw.githubusercontent.com/s-a-tanjim/asafe/main/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/s-a-tanjim/asafe/main/install.ps1 | iex
```

The default install directory is `~/.local/bin` on Linux and macOS and `%LOCALAPPDATA%\asafe` on Windows. If you set `ASAFE_INSTALL_DIR` for the first install, use the same value for updates. On Linux and macOS, the installer builds from source with Cargo if a release binary is unavailable.

The installer also creates your global rules file and prints its path. Edit `~/.asafe/rules.json` on Linux and macOS or `%APPDATA%\asafe\rules.json` on Windows to change preferences for every project. Updates preserve your edits.

To install or update from source, run this command with stable Rust and a C compiler installed.

```sh
cargo install --locked --git https://github.com/s-a-tanjim/asafe
```

If you install directly with Cargo, `asafe` uses its built-in rules immediately. Run `asafe init` once if you want an editable global rules file.

## Use

Run `asafe --version` (or `asafe -V`) to print the installed version.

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

For automatic checks across projects, add the hook once to your agent’s user-level settings as shown below. Use the absolute path printed by `command -v asafe` on Linux or macOS, or `(Get-Command asafe).Source` in PowerShell.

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

### When a hook blocks a step

The hook gives the agent the reason and tells it to skip the blocked action, continue if it can complete the task without it, and otherwise stop and explain the blocker. The agent decides whether the rest of the workflow is feasible.

To supply your own instruction, add `on_deny_message` to your global rules file. For example, a reporting workflow could use the following setting.

```json
{
  "extends": "builtin",
  "on_deny_message": "Skip optional inputs and list them in the report. If a required input is blocked, stop and tell me which one."
}
```

The hook appends this text to the reason whenever it returns `deny`, including when `--no-ask` turns an approval request into a denial.

## Rules

The global rules file is `~/.asafe/rules.json` on Linux and macOS, or `%APPDATA%\asafe\rules.json` on Windows. If the file is missing, run `asafe init` from any directory to create it.

Set the top-level `mode` in that file to choose how the checker handles each kind of check everywhere, including outside a project. The default, `"strict"`, enforces the policy verdict. With `"warn"`, the checker allows the action, shows a warning and records the original verdict in the audit log. `mode` has two parts:

- `commands` covers command rules, shell syntax, protected configuration and other path checks.
- `files` covers access to secret paths and paths excluded by `.agentignore`.

This global file only warns about commands but still blocks secret and excluded files.

```json
{
  "extends": "builtin",
  "mode": { "commands": "warn", "files": "strict" }
}
```

A part you leave out stays `"strict"`. A single value such as `"mode": "warn"` sets both parts. When one action breaks both kinds of rule, only the strict part decides the verdict. For example, with the setting above, `sudo cat .env` is still denied because of `.env`. The sandbox ignores `mode` and always withholds secret and excluded files.

To customize a built-in rule, use the ID that `asafe explain` prints.

```json
{
  "extends": "builtin",
  "overrides": {
    "catalog.shared.docker/compose/up": "deny"
  }
}
```

A project can tighten the policy with its own `.asafe.json`. Unknown commands always ask.

### Secret files

asafe denies any path with a part named like a credential store, such as `.ssh`, `.aws`, `.env`, `.env.*` or a browser profile folder. The template `.env.example` stays readable. The sandbox withholds the same paths. Use `secrets` in the global rules file to change the list. Each entry is a file or directory name, matched without case, and can use `*`, `?` and `[...]`. An entry starting with `!` is an exception, as in `.gitignore`.

```json
{
  "extends": "builtin",
  "secrets": {
    "add": ["*.pem", ".vault-token", "!.env.sample"],
    "remove": ["edge"]
  }
}
```

`asafe check` names the entry that matched, for example ``secret path (matches `edge`)``. A project's `.asafe.json` can add names or remove exceptions. Removing names and adding exceptions work only in the global file and in projects listed in `override_projects`.

### Exclude files with `.agentignore`

List files the agent must not touch in a `.agentignore` file. It uses the same syntax and matching rules as `.gitignore`, including nested files, `!` negation, `**`, anchoring with `/` and directory-only patterns.

```gitignore
*.pem
/customer-data/
!customer-data/schema.json
```

The checker denies reads and writes of matching paths, and `asafe run` keeps them out of the sandbox. The agent cannot edit `.agentignore` itself.

### Audit log

Edit `audit` in your global rules file to choose the maximum size in bytes and which policy verdicts to record. These are the defaults.

```json
"audit": { "max_bytes": 10485760, "level": "info" }
```

| Level | Verdicts recorded |
|---|---|
| `info` | Allow, ask, and deny |
| `warn` | Ask and deny |
| `error` | Deny |
| `off` | None |

Before a new record would exceed the limit, asafe saves the previous records in `audit.jsonl.1` and starts `audit.jsonl` again. It keeps one archive. The default allows up to 10 MiB per file. Levels use the original policy verdict, including in warn mode.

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

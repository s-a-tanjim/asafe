# asafe reference

asafe checks Bash, PowerShell and Windows Command Prompt commands for coding agents. It prints a verdict and the rules behind it. Its OS sandbox can also restrict file and socket access for a running program and its children.

## Build and use

Build with stable Rust and a C compiler for the tree-sitter parsers.

```sh
cargo build --locked --release
target/release/asafe explain 'sort -uo result input'
```

| Command | Result |
|---|---|
| `asafe check [--shell SHELL] "COMMAND"` | Prints `allow`, `ask` or `deny` |
| `asafe explain [--shell SHELL] "COMMAND"` | Also prints the deciding rules and path checks |
| `asafe --path [--shell SHELL] SCRIPT` | Checks the current contents of a shell script |
| `asafe CMD [ARGS]...` | Runs an allowed command and returns its exit status |
| `asafe run [--no-net] [--ro PATH]... [--rw PATH]... -- CMD [ARGS]...` | Runs any command under the platform sandbox |
| `asafe hook` | Reads a Claude Code or Gemini CLI hook event from stdin |
| `asafe init` | Copies existing global rules or the defaults into the config directory |

For `check`, `explain` and `--path`, stdout contains the verdict and stderr contains the explanation. Exit codes are 0 for allow, 2 for deny or setup failure, and 3 for ask. Guarded execution stops on both ask and deny. Use `run` when running arbitrary code, building an unfamiliar repository, or recursively searching files.

### Windows shells

Command text defaults to PowerShell on Windows and Bash on Linux and macOS. Use `--shell cmd` for Command Prompt syntax, including when calling asafe from an interactive Command Prompt. The selector accepts `bash`, `powershell` (or `pwsh`) and `cmd` (or `cmd.exe`) on every platform.

```powershell
asafe check "Get-Content -LiteralPath 'release notes.txt' | Select-Object -First 1"
asafe check --shell cmd "dir /b && type README.md"
asafe --path build.ps1
asafe --path build.cmd
```

File checks select PowerShell for `.ps1`, `.psm1` and `.psd1`, Command Prompt for `.cmd` and `.bat`, and Bash for `.sh` and `.bash`. Other extensions use the platform default. Use `--shell` to override the extension. Scripts can be UTF-8, including a BOM. PowerShell files can also use UTF-16 with a BOM.

The checker inspects literal commands and paths in chains, pipelines and redirections. For example, `gc .env` in PowerShell and `type .env` in Command Prompt both yield `deny`. Computed arguments such as `$env:TEMP` or `%TEMP%`, script blocks, batch control flow and unrecognized commands require review. A PowerShell pipeline that supplies file paths to `Get-Content` also requires review.

For guarded execution, pass the interpreter and command explicitly. `-NoProfile` and `/d` suppress PowerShell profiles and Command Prompt AutoRun commands during startup.

```powershell
asafe powershell.exe -NoProfile -Command "Get-Location"
asafe cmd.exe /d /c "dir /b && type README.md"
```

Use `--path` to inspect a saved Windows script. Guarded commands that invoke a batch script or use PowerShell `-File` are blocked because the file can change between checking and execution.

## Rules and project overrides

The binary embeds four rule files. Shared rules cover external programs such as Git, Docker and Cargo. The other files hold rules specific to Bash, PowerShell or Command Prompt. A shell file declares its scope once. Each authored rule has a stable ID that appears in `asafe explain` and the audit log. [Shared](rules/shared.json) · [Bash](rules/bash.json) · [PowerShell](rules/powershell.json) · [Command Prompt](rules/cmd.json)

The reference catalogue adds **5,806 distinct standalone command names and 1,740 distinct subcommands**. The count deduplicates names across shells and excludes option combinations. These entries live under `review_commands`, grouped by review reason. If no explicit rule matches, the checker returns `ask` for the longest matching catalogue prefix. For example, `asafe explain "docker compose up"` identifies `catalog.shared.docker/compose/up`. Unknown commands also require review.

Run `asafe init` to create `~/.asafe/rules.json` or `%APPDATA%\asafe\rules.json` on Windows. A fresh configuration uses `"extends": "builtin"` to load the rules shipped with the binary. Existing global files without `extends` keep their replacement semantics. When the primary file is absent, asafe checks `asafe/rules.json` and `safe/rules.json` under `$XDG_CONFIG_HOME` or `~/.config`. [Starter configuration](rules.default.json)

Use `overrides` to change an action by ID. This global policy asks before reading files with PowerShell and denies starting a Docker Compose project.

```json
{
  "extends": "builtin",
  "overrides": {
    "powershell.get-content": "ask",
    "catalog.shared.docker/compose/up": "deny"
  }
}
```

A named override keeps the command prefix and argument conditions. Overriding a catalogue entry turns it into an explicit rule for that prefix and its remaining arguments. To allow a narrower invocation, add an explicit rule with `cmd` and an argument condition such as `max_args`. Duplicate IDs and overrides that reference unknown IDs fail policy loading.

Project files apply from the filesystem root down to the invocation directory. A project can tighten policy through `.asafe.json` or the legacy `.safe.json`. To allow a particular checkout to relax a rule, add its absolute path to the global `override_projects` array. Its `.asafe.json` can then use the same `overrides` object or replace inherited rules with matching selectors. The global policy controls sandbox write grants and warn mode.

| Selector | Meaning |
|---|---|
| `shell` | Optional scope of `bash`, `powershell` or `cmd`. Omit for a shared rule. Windows command names are case-insensitive. Common PowerShell aliases match their cmdlet rule |
| `id` | Optional stable identifier for a custom rule |
| `allowed_parameters` | PowerShell parameter names accepted by this rule, matched case-insensitively. An unlisted parameter requires review. The bundled cmdlet parameter checks also apply to legacy policies |
| `cmd` | Exact argument prefix, such as `["git", "status"]` |
| `any_arg` | Any listed argument matches. Restrictive rules also recognize combined short flags, attached short-option values and abbreviated long options |
| `max_args` | Maximum number of remaining arguments, including options |
| `max_operands` | Maximum number of remaining non-option arguments. A single dash is an operand. After the first operand or a double dash, every argument is an operand. Separate option values count conservatively |
| `outside_project` | Matches an operand outside the invocation directory. A restrictive rule also matches an unresolved operand |

Among explicit matches, deny takes precedence over ask, then allow. Path and shell-syntax checks can raise the verdict independently. Unknown commands require approval. For example, the defaults allow `uniq -c input`, ask about `uniq input output`, and deny `rm ../outside`. They allow version queries for Cargo, Rust, Node and Python. Executing project build scripts requires a separate decision.

The checker follows symlinks through existing path components, including the parent of a new file. It checks literal operands and redirects for SSH, cloud, dotenv and browser-profile paths. Computed file operands and uncertain directory changes require review. The checker cannot predict every file opened through a program's configuration or distinguish private content stored under an ordinary name.

A hook denies a plain `bash script.sh` invocation because the file can change before the harness opens it. For a guarded launch, use `asafe bash script.sh arg`. asafe reads the file once, checks that snapshot and passes those bytes to the shell with `-c`. The script path becomes `$0` and the remaining arguments become positional parameters. Scripts that depend on file-backed interpreter metadata such as `BASH_SOURCE` should run under the sandbox.

## Agent hooks

Install the hook in user-level settings with an absolute path to the installed binary. To cover Claude Code tools, including MCP and notebook edits, add this to `~/.claude/settings.json`.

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

The hook uses the matching parser for tools named `Bash`, `PowerShell` or `Cmd`. Gemini's `run_shell_command` uses PowerShell on Windows and Bash elsewhere. Gemini CLI uses the same hook command under the `BeforeTool` event in `~/.gemini/settings.json`. [Gemini shell tool](https://geminicli.com/docs/tools/shell/)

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

Shell tools use the command checker. File and notebook tools check their target paths. Secret paths are denied, as are edits to asafe policies, agent settings, Git configuration and Git hooks. MCP tools use their full tool name as a command selector and require review by default. For example, a rule for `["mcp__docs__search"]` applies to that tool. Known path and command fields also pass through the checker. Unrecognized tools require review. An allow verdict leaves the harness's normal permissions in effect. Claude receives an explicit ask decision. Gemini's BeforeTool protocol offers allow and deny, so an ask blocks the call with a reason. [Claude hook reference](https://code.claude.com/docs/en/hooks) · [Gemini hook reference](https://geminicli.com/docs/hooks/reference/)

Each static verdict appends one JSON object to `audit.jsonl` alongside the global rules. Records include the timestamp, working directory, entry point, matched rules, policy verdict and effective verdict. Arguments and script bodies are omitted. Global `"mode": "warn"` reports what strict mode would block. An audit write failure stops the check.

## Sandbox

```sh
asafe run --no-net -- sh -c 'make test'
asafe run --ro ~/toolchain --rw ~/build-cache -- ./build.sh
```

Start from the directory the program needs to work in. Additional paths must exist. The global `rw` array supplies persistent writable grants. Use an environment containing only credentials the child is meant to receive. The child inherits its environment and standard streams.

- **Linux** requires x86-64 or AArch64, Landlock ABI 5 and seccomp. Readable system paths include executables, libraries, public certificates and resolver files. A private writable `TMPDIR` is removed when the command exits. A seccomp filter blocks creation of Unix sockets in both network modes. `--no-net` also blocks IPv4 and IPv6 socket creation. Setup fails if the restrictions cannot be enforced. [Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html)
- **macOS** uses a default-deny Seatbelt profile via `/usr/bin/sandbox-exec`, a private `TMPDIR`, and explicit path grants. Online mode permits IP sockets. `--no-net` omits the network grants.
- **Windows** launches a per-run low-privilege AppContainer with no network capabilities. It grants its SID access to eligible files using NTFS ACLs. The program can also read what Windows shares with every app package, such as system executables and libraries. A kill-on-close job contains its descendants. asafe removes temporary ACL entries and the profile on normal exit. Forced termination of the launcher can leave the temporary SID's ACL entries and profile behind. [AppContainer documentation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-)

The launcher inspects project and extra paths before starting the program. Keep credentials outside writable trees for the duration of a run. A recursive grant includes files another process places in that tree later. An existing secret, protected config or multiply linked file splits the grant into smaller subtrees. Ordinary siblings remain accessible. Creating a new sibling directly in the split directory can fail. Use an existing clean work or output directory when a tool needs to create files there.

### Running Claude Code

On Linux, Claude Code 2.1.332 completed `--init-only` in a fresh project with the native executable readable and a separate Claude configuration directory writable. In the same setup, a local MCP configuration edit wrote `.claude.json`, backups and session state there. These smoke checks ran offline.

```sh
mkdir -p "$HOME/.local/state/asafe-claude"
export CLAUDE_CONFIG_DIR="$HOME/.local/state/asafe-claude"
claude_bin="$(command -v claude)"
asafe run --no-net --ro "$claude_bin" --rw "$CLAUDE_CONFIG_DIR" -- "$claude_bin" --init-only
```

Use the network-enabled mode for model requests. If the agent also runs the asafe hook inside the sandbox, initialize the audit log with `asafe check true`. Grant the installed hook binary and each active policy file with `--ro`, and grant the existing `audit.jsonl` with `--rw`. A process granted write access to that log can change it.

## Catalogue sources

The catalogue derives command names from the English tldr-pages reference and 22 Windows PowerShell modules in Microsoft Learn. It uses documentation as a proxy for common usage. The import deduplicates names, verifies tldr titles against usage examples, and assigns asafe review reasons. The source material is licensed under CC BY 4.0 by the tldr-pages team and contributors and by Microsoft and contributors. [tldr-pages revision](https://github.com/tldr-pages/tldr/tree/2f4c2a112be1143038083a0dcfeb5868e7c93c69) · [Microsoft documentation tree](https://api.github.com/repos/MicrosoftDocs/windows-powershell-docs/git/trees/17e4dc3c48450c1e7100a3983a5e047a986cc60d?recursive=1) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

To reproduce the checked-in catalogue, download the pinned inputs and run the importer. Ordinary builds and checks use the embedded JSON files.

```sh
curl -fsSL https://codeload.github.com/tldr-pages/tldr/tar.gz/2f4c2a112be1143038083a0dcfeb5868e7c93c69 -o /tmp/asafe-tldr.tar.gz
curl -fsSL 'https://api.github.com/repos/MicrosoftDocs/windows-powershell-docs/git/trees/17e4dc3c48450c1e7100a3983a5e047a986cc60d?recursive=1' -o /tmp/asafe-powershell.json
python3 scripts/update_catalog.py /tmp/asafe-tldr.tar.gz /tmp/asafe-powershell.json
```

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

The integration tests use temporary home and project directories. Socket tests need permission to create local TCP and Unix listeners in the parent test process. CI is configured to run the suite on Linux, macOS and Windows and upload each platform's release executable, rule files, README and license in a tar archive.
